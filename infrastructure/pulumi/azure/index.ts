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
    const group = new azure.resources.ResourceGroup(`${options.name}-rg`, { location }, { parent: options.parent });
    const network = new azure.network.VirtualNetwork(`${options.name}-vnet`, {
        resourceGroupName: group.name,
        location,
        addressSpace: { addressPrefixes: ["10.40.0.0/16"] },
    }, { parent: options.parent });
    const subnet = new azure.network.Subnet(`${options.name}-subnet`, {
        resourceGroupName: group.name,
        virtualNetworkName: network.name,
        addressPrefix: "10.40.1.0/24",
    }, { parent: options.parent });
    return { networkId: network.id, subnetIds: pulumi.output([subnet.id]), resourceGroupName: group.name };
}

export function createData(options: DataOptions): DataOutputs {
    const config = new pulumi.Config("azure-native");
    const location = config.get("location") ?? "eastus";
    const server = new azure.dbforpostgresql.Server(`${options.name}-postgres-flexible`, {
        resourceGroupName: options.network.resourceGroupName!,
        location,
        version: "15",
        administratorLogin: "tessera_admin",
        administratorLoginPassword: new pulumi.Config().requireSecret("dbPassword"),
        sku: { name: "Standard_B2s", tier: "Burstable" },
        storage: { storageSizeGB: 32, autoGrow: "Enabled" },
        backup: { backupRetentionDays: options.environment === "prod" ? 14 : 7, geoRedundantBackup: "Disabled" },
        network: { publicNetworkAccess: "Enabled" },
    }, { parent: options.parent });
    const cache = new azure.redis.Redis(`${options.name}-redis`, {
        resourceGroupName: options.network.resourceGroupName!,
        location,
        sku: { name: options.environment === "prod" ? "Standard" : "Basic", family: "C", capacity: 1 },
        enableNonSslPort: false,
        minimumTlsVersion: "1.2",
    }, { parent: options.parent });
    return { databaseEndpoint: server.fullyQualifiedDomainName, cacheEndpoint: cache.hostName };
}

export function createApp(options: AppOptions): AppOutputs {
    const config = new pulumi.Config("azure-native");
    const cluster = new azure.containerservice.ManagedCluster(`${options.name}-aks`, {
        resourceGroupName: options.network.resourceGroupName!,
        location: config.get("location") ?? "eastus",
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
        networkProfile: { networkPlugin: "azure", loadBalancerSku: "standard" },
    }, { parent: options.parent });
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