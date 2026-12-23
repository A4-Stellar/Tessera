import * as pulumi from "@pulumi/pulumi";
import * as azure from "@pulumi/azure-native";
import {
    AppOutputs,
    AppOptions,
    DataOptions,
    DataOutputs,
    NetworkOptions,
    NetworkOutputs,
    ObservabilityOptions,
    ObservabilityOutputs,
} from "../providers/types";

export function createNetwork(options: NetworkOptions): NetworkOutputs {
    const config = new pulumi.Config("azure-native");
    const location = config.get("location") ?? "eastus";
    const tags = {
        Environment: options.environment,
        Project: "tessera",
        DataClassification: "regulated",
        ManagedBy: "pulumi",
    };
    const group = new azure.resources.ResourceGroup(`${options.name}-rg`, { location, tags }, { parent: options.parent });
    const network = new azure.network.VirtualNetwork(`${options.name}-vnet`, {
        resourceGroupName: group.name,
        location,
        addressSpace: { addressPrefixes: ["10.40.0.0/16"] },
        tags,
    }, { parent: options.parent });
    const aksSubnet = new azure.network.Subnet(`${options.name}-aks-subnet`, {
        resourceGroupName: group.name,
        virtualNetworkName: network.name,
        addressPrefix: "10.40.1.0/24",
    }, { parent: options.parent });
    const dataSubnet = new azure.network.Subnet(`${options.name}-data-subnet`, {
        resourceGroupName: group.name,
        virtualNetworkName: network.name,
        addressPrefix: "10.40.2.0/24",
        delegations: [{
            name: "postgresql-flexible-server",
            serviceName: "Microsoft.DBforPostgreSQL/flexibleServers",
        }],
    }, { parent: options.parent });
    const privateEndpointSubnet = new azure.network.Subnet(`${options.name}-private-endpoint-subnet`, {
        resourceGroupName: group.name,
        virtualNetworkName: network.name,
        addressPrefix: "10.40.3.0/24",
        privateEndpointNetworkPolicies: "Disabled",
        privateLinkServiceNetworkPolicies: "Disabled",
    }, { parent: options.parent });
    return {
        networkId: network.id,
        subnetIds: pulumi.output([aksSubnet.id, dataSubnet.id, privateEndpointSubnet.id]),
        resourceGroupName: group.name,
    };
}

export function createData(options: DataOptions): DataOutputs {
    const config = new pulumi.Config("azure-native");
    const location = config.get("location") ?? "eastus";
    const tenantId = config.require("tenantId");
    const tags = {
        Environment: options.environment,
        Project: "tessera",
        DataClassification: "regulated",
        ManagedBy: "pulumi",
    };
    const [aksSubnetId, dataSubnetId, privateEndpointSubnetId] = [
        options.network.subnetIds.apply(ids => ids[0]),
        options.network.subnetIds.apply(ids => ids[1]),
        options.network.subnetIds.apply(ids => ids[2]),
    ];
    void aksSubnetId;

    const postgresDnsZone = new azure.privatedns.PrivateZone(`${options.name}-postgres-dns`, {
        resourceGroupName: options.network.resourceGroupName!,
        privateZoneName: "privatelink.postgres.database.azure.com",
        location: "global",
        tags,
    }, { parent: options.parent });
    new azure.privatedns.VirtualNetworkLink(`${options.name}-postgres-dns-link`, {
        resourceGroupName: options.network.resourceGroupName!,
        privateZoneName: postgresDnsZone.name,
        virtualNetworkLinkName: `${options.name}-postgres-dns-link`,
        virtualNetwork: { id: options.network.networkId },
        location: "global",
        registrationEnabled: false,
        tags,
    }, { parent: options.parent });

    const server = new azure.dbforpostgresql.Server(`${options.name}-postgres-flexible`, {
        resourceGroupName: options.network.resourceGroupName!,
        location,
        version: "16",
        administratorLogin: "tessera_admin",
        administratorLoginPassword: new pulumi.Config().requireSecret("dbPassword"),
        sku: {
            name: options.environment === "prod" ? "Standard_D4s_v3" : "Standard_B2s",
            tier: options.environment === "prod" ? "GeneralPurpose" : "Burstable",
        },
        storage: { storageSizeGB: 32, autoGrow: "Enabled" },
        backup: { backupRetentionDays: options.environment === "prod" ? 14 : 7, geoRedundantBackup: "Disabled" },
        network: {
            publicNetworkAccess: "Disabled",
            delegatedSubnetResourceId: dataSubnetId,
            privateDnsZoneArmResourceId: postgresDnsZone.id,
        },
        highAvailability: options.environment === "prod"
            ? { mode: "ZoneRedundant", standbyAvailabilityZone: "2" }
            : undefined,
        tags,
    }, { parent: options.parent });
    new azure.dbforpostgresql.Configuration(`${options.name}-postgres-extensions`, {
        resourceGroupName: options.network.resourceGroupName!,
        serverName: server.name,
        configurationName: "azure.extensions",
        value: "VECTOR",
        source: "user-override",
    }, { parent: options.parent, dependsOn: [server] });

    const redisDnsZone = new azure.privatedns.PrivateZone(`${options.name}-redis-dns`, {
        resourceGroupName: options.network.resourceGroupName!,
        privateZoneName: "privatelink.redis.cache.windows.net",
        location: "global",
        tags,
    }, { parent: options.parent });
    new azure.privatedns.VirtualNetworkLink(`${options.name}-redis-dns-link`, {
        resourceGroupName: options.network.resourceGroupName!,
        privateZoneName: redisDnsZone.name,
        virtualNetworkLinkName: `${options.name}-redis-dns-link`,
        virtualNetwork: { id: options.network.networkId },
        location: "global",
        registrationEnabled: false,
        tags,
    }, { parent: options.parent });

    const cache = new azure.redis.Redis(`${options.name}-redis`, {
        resourceGroupName: options.network.resourceGroupName!,
        location,
        sku: { name: options.environment === "prod" ? "Standard" : "Basic", family: "C", capacity: 1 },
        enableNonSslPort: false,
        minimumTlsVersion: "1.2",
        publicNetworkAccess: "Disabled",
        tags,
    }, { parent: options.parent });
    new azure.network.PrivateEndpoint(`${options.name}-redis-private-endpoint`, {
        resourceGroupName: options.network.resourceGroupName!,
        location,
        subnet: { id: privateEndpointSubnetId },
        privateLinkServiceConnections: [{
            name: `${options.name}-redis-link`,
            privateLinkServiceId: cache.id,
            groupIds: ["redisCache"],
        }],
        tags,
    }, { parent: options.parent });

    const keyVaultDnsZone = new azure.privatedns.PrivateZone(`${options.name}-kv-dns`, {
        resourceGroupName: options.network.resourceGroupName!,
        privateZoneName: "privatelink.vaultcore.azure.net",
        location: "global",
        tags,
    }, { parent: options.parent });
    new azure.privatedns.VirtualNetworkLink(`${options.name}-kv-dns-link`, {
        resourceGroupName: options.network.resourceGroupName!,
        privateZoneName: keyVaultDnsZone.name,
        virtualNetworkLinkName: `${options.name}-kv-dns-link`,
        virtualNetwork: { id: options.network.networkId },
        location: "global",
        registrationEnabled: false,
        tags,
    }, { parent: options.parent });

    const vault = new azure.keyvault.Vault(`${options.name}-keyvault`, {
        resourceGroupName: options.network.resourceGroupName!,
        location,
        properties: {
            tenantId,
            sku: { family: "A", name: "standard" },
            enableRbacAuthorization: true,
            enableSoftDelete: true,
            enablePurgeProtection: options.environment === "prod",
            publicNetworkAccess: "Disabled",
            networkAcls: { bypass: "AzureServices", defaultAction: "Deny" },
        },
        tags,
    }, { parent: options.parent });
    new azure.network.PrivateEndpoint(`${options.name}-kv-private-endpoint`, {
        resourceGroupName: options.network.resourceGroupName!,
        location,
        subnet: { id: privateEndpointSubnetId },
        privateLinkServiceConnections: [{
            name: `${options.name}-kv-link`,
            privateLinkServiceId: vault.id,
            groupIds: ["vault"],
        }],
        tags,
    }, { parent: options.parent });
    return {
        databaseEndpoint: server.fullyQualifiedDomainName,
        cacheEndpoint: cache.hostName,
        secretStoreId: vault.id,
    };
}

export function createApp(options: AppOptions): AppOutputs {
    const config = new pulumi.Config("azure-native");
    const tags = {
        Environment: options.environment,
        Project: "tessera",
        DataClassification: "regulated",
        ManagedBy: "pulumi",
    };
    const location = config.get("location") ?? "eastus";
    const cluster = new azure.containerservice.ManagedCluster(`${options.name}-aks`, {
        resourceGroupName: options.network.resourceGroupName!,
        location,
        dnsPrefix: `tessera-${options.environment}`,
        identity: { type: "SystemAssigned" },
        agentPoolProfiles: [{
            name: "system",
            count: options.environment === "prod" ? 3 : 1,
            mode: "System",
            vmSize: "Standard_D2s_v5",
            osType: "Linux",
            type: "VirtualMachineScaleSets",
            vnetSubnetID: options.network.subnetIds.apply(ids => ids[0]),
        }],
        networkProfile: {
            networkPlugin: "azure",
            networkPolicy: "calico",
            loadBalancerSku: "standard",
            outboundType: "userDefinedRouting",
        },
        apiServerAccessProfile: { enablePrivateCluster: true },
        oidcIssuerProfile: { enabled: true },
        securityProfile: { workloadIdentity: { enabled: true } },
        addonProfiles: {
            azureKeyvaultSecretsProvider: { enabled: true },
        },
        tags,
    }, { parent: options.parent });

    if (options.data.secretStoreId) {
        new azure.authorization.RoleAssignment(`${options.name}-kv-workload-role`, {
            scope: options.data.secretStoreId,
            principalId: cluster.identity.apply(identity => identity?.principalId ?? ""),
            principalType: "ServicePrincipal",
            roleDefinitionId: "/providers/Microsoft.Authorization/roleDefinitions/4633458b-4917-49c0-9b3b-5b8e7c8a8d17",
        }, { parent: options.parent });
    }
    return { applicationId: cluster.id, applicationEndpoint: cluster.fqdn };
}

export function createObservability(options: ObservabilityOptions): ObservabilityOutputs {
    const config = new pulumi.Config("azure-native");
    const workspace = new azure.operationalinsights.Workspace(`${options.name}-logs`, {
        resourceGroupName: options.network.resourceGroupName!,
        location: config.get("location") ?? "eastus",
        sku: { name: "PerGB2018" },
        retentionInDays: options.environment === "prod" ? 90 : 30,
    }, { parent: options.parent });
    return { observabilityId: workspace.id };
}