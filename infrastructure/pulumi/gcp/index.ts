import * as pulumi from "@pulumi/pulumi";
import * as gcp from "@pulumi/gcp";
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
    const config = new pulumi.Config("gcp");
    const project = config.require("project");
    const region = config.get("region") ?? "us-central1";
    const network = new gcp.compute.Network(`${options.name}-vpc`, {
        project,
        autoCreateSubnetworks: false,
        description: "Tessera private application network",
    }, { parent: options.parent });
    const subnet = new gcp.compute.Subnetwork(`${options.name}-subnet`, {
        project,
        region,
        network: network.id,
        ipCidrRange: "10.30.0.0/20",
        privateIpGoogleAccess: true,
    }, { parent: options.parent });
    const privateRange = new gcp.compute.GlobalAddress(`${options.name}-private-range`, {
        project,
        purpose: "VPC_PEERING",
        addressType: "INTERNAL",
        prefixLength: 16,
        network: network.id,
    }, { parent: options.parent });
    new gcp.servicenetworking.Connection(`${options.name}-private-service-access`, {
        network: network.id,
        service: "servicenetworking.googleapis.com",
        reservedPeeringRanges: [privateRange.name],
    }, { parent: options.parent });
    return {
        networkId: network.id,
        subnetIds: pulumi.output([subnet.id]),
        privateRangeName: privateRange.name,
    };
}

export function createData(options: DataOptions): DataOutputs {
    const config = new pulumi.Config("gcp");
    const project = config.require("project");
    const region = config.get("region") ?? "us-central1";
    const instance = new gcp.sql.DatabaseInstance(`${options.name}-cloudsql`, {
        project,
        region,
        databaseVersion: "POSTGRES_15",
        settings: {
            tier: "db-custom-2-7680",
            diskAutoresize: true,
            diskAutoresizeLimit: 256,
            ipConfiguration: {
                ipv4Enabled: false,
                privateNetwork: options.network.networkId,
                requireSsl: true,
                allocatedIpRange: options.network.privateRangeName,
            },
            backupConfiguration: { enabled: true, pointInTimeRecoveryEnabled: true },
        },
        deletionProtection: options.environment === "prod",
    }, { parent: options.parent });
    new gcp.sql.Database(`${options.name}-database`, {
        project,
        instance: instance.name,
        name: "tessera",
    }, { parent: options.parent });
    new gcp.sql.User(`${options.name}-database-user`, {
        project,
        instance: instance.name,
        name: "tessera_app",
        password: new pulumi.Config().requireSecret("dbPassword"),
    }, { parent: options.parent });
    const cache = new gcp.redis.Instance(`${options.name}-memorystore`, {
        project,
        region,
        tier: "STANDARD_HA",
        memorySizeGb: 1,
        authorizedNetwork: options.network.networkId,
        connectMode: "PRIVATE_SERVICE_ACCESS",
        redisVersion: "REDIS_7_0",
        labels: { environment: options.environment, project: "tessera", managed_by: "pulumi" },
    }, { parent: options.parent });
    return { databaseEndpoint: instance.firstIpAddress, cacheEndpoint: cache.host };
}

export function createApp(options: AppOptions): AppOutputs {
    const config = new pulumi.Config("gcp");
    const project = config.require("project");
    const region = config.get("region") ?? "us-central1";
    const service = new gcp.cloudrun.Service(`${options.name}-cloudrun`, {
        project,
        location: region,
        template: {
            spec: {
                containers: [{
                    image: config.get("image") ?? "us-docker.pkg.dev/cloudrun/container/hello",
                    ports: [{ containerPort: 8080 }],
                    envs: [
                        { name: "DATABASE_HOST", value: options.data.databaseEndpoint },
                        { name: "CACHE_HOST", value: options.data.cacheEndpoint },
                    ],
                }],
                timeoutSeconds: 300,
            },
            metadata: { annotations: { "autoscaling.knative.dev/maxScale": options.environment === "prod" ? "20" : "3" } },
        },
        traffics: [{ percent: 100, latestRevision: true }],
        autogenerateRevisionName: true,
    }, { parent: options.parent });
    return { applicationId: service.id, applicationEndpoint: service.statuses.apply(statuses => statuses?.[0]?.url ?? "") };
}

export function createObservability(options: ObservabilityOptions): ObservabilityOutputs {
    const config = new pulumi.Config("gcp");
    const metric = new gcp.logging.Metric(`${options.name}-error-metric`, {
        project: config.require("project"),
        filter: "resource.type=\"cloud_run_revision\" AND severity>=ERROR",
        metricDescriptor: { metricKind: "DELTA", valueType: "INT64", unit: "1" },
    }, { parent: options.parent });
    return { observabilityId: metric.id };
}