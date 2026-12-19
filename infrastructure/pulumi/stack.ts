import * as pulumi from "@pulumi/pulumi";
import * as aws from "./aws";
import * as gcp from "./gcp";
import * as azure from "./azure";
import {
    AppOutputs,
    DataOutputs,
    NetworkOutputs,
    ObservabilityOutputs,
} from "./providers/types";

export type CloudProvider = "aws" | "gcp" | "azure";

export interface TesseraStackArgs {
    cloud: CloudProvider;
    environment: string;
}

interface ProviderLayers {
    createNetwork: typeof aws.createNetwork;
    createData: typeof aws.createData;
    createApp: typeof aws.createApp;
    createObservability: typeof aws.createObservability;
}

export class NetworkLayer extends pulumi.ComponentResource {
    readonly networkId: pulumi.Output<string>;
    readonly subnetIds: pulumi.Output<string[]>;
    readonly outputs: NetworkOutputs;

    constructor(name: string, cloud: CloudProvider, environment: string, parent: pulumi.ComponentResource) {
        super("tessera:layers:NetworkLayer", name, {}, { parent });
        const provider = providerFor(cloud);
        this.outputs = provider.createNetwork({ name, environment, parent: this });
        this.networkId = this.outputs.networkId;
        this.subnetIds = this.outputs.subnetIds;
        this.registerOutputs(this.outputs);
    }
}

export class DataLayer extends pulumi.ComponentResource {
    readonly databaseEndpoint: pulumi.Output<string>;
    readonly cacheEndpoint: pulumi.Output<string>;
    readonly outputs: DataOutputs;

    constructor(name: string, cloud: CloudProvider, environment: string, network: NetworkOutputs, parent: pulumi.ComponentResource) {
        super("tessera:layers:DataLayer", name, {}, { parent });
        this.outputs = providerFor(cloud).createData({ name, environment, network, parent: this });
        this.databaseEndpoint = this.outputs.databaseEndpoint;
        this.cacheEndpoint = this.outputs.cacheEndpoint;
        this.registerOutputs(this.outputs);
    }
}

export class AppLayer extends pulumi.ComponentResource {
    readonly applicationId: pulumi.Output<string>;
    readonly applicationEndpoint: pulumi.Output<string>;
    readonly outputs: AppOutputs;

    constructor(name: string, cloud: CloudProvider, environment: string, network: NetworkOutputs, data: DataOutputs, parent: pulumi.ComponentResource) {
        super("tessera:layers:AppLayer", name, {}, { parent });
        this.outputs = providerFor(cloud).createApp({ name, environment, network, data, parent: this });
        this.applicationId = this.outputs.applicationId;
        this.applicationEndpoint = this.outputs.applicationEndpoint;
        this.registerOutputs(this.outputs);
    }
}

export class ObservabilityLayer extends pulumi.ComponentResource {
    readonly observabilityId: pulumi.Output<string>;

    constructor(name: string, cloud: CloudProvider, environment: string, app: AppOutputs, network: NetworkOutputs, parent: pulumi.ComponentResource) {
        super("tessera:layers:ObservabilityLayer", name, {}, { parent });
        const outputs: ObservabilityOutputs = providerFor(cloud).createObservability({ name, environment, app, network, parent: this });
        this.observabilityId = outputs.observabilityId;
        this.registerOutputs(outputs);
    }
}

export class TesseraStack extends pulumi.ComponentResource {
    readonly cloud: CloudProvider;
    readonly environment: string;
    readonly network: NetworkLayer;
    readonly data: DataLayer;
    readonly app: AppLayer;
    readonly observability: ObservabilityLayer;

    constructor(name: string, args: TesseraStackArgs, opts?: pulumi.ComponentResourceOptions) {
        super("tessera:stack:TesseraStack", name, {}, opts);
        this.cloud = args.cloud;
        this.environment = args.environment;
        this.network = new NetworkLayer(`${name}-network`, args.cloud, args.environment, this);
        this.data = new DataLayer(`${name}-data`, args.cloud, args.environment, this.network.outputs, this);
        this.app = new AppLayer(`${name}-app`, args.cloud, args.environment, this.network.outputs, this.data.outputs, this);
        this.observability = new ObservabilityLayer(`${name}-observability`, args.cloud, args.environment, this.app.outputs, this.network.outputs, this);
        this.registerOutputs({
            cloud: this.cloud,
            environment: this.environment,
            networkId: this.network.networkId,
            databaseEndpoint: this.data.databaseEndpoint,
            cacheEndpoint: this.data.cacheEndpoint,
            applicationId: this.app.applicationId,
            applicationEndpoint: this.app.applicationEndpoint,
            observabilityId: this.observability.observabilityId,
        });
    }
}

function providerFor(cloud: CloudProvider): ProviderLayers {
    switch (cloud) {
        case "aws": return aws;
        case "gcp": return gcp;
        case "azure": return azure;
    }
}