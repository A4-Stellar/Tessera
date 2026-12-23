import * as pulumi from "@pulumi/pulumi";

export interface NetworkOutputs {
    networkId: pulumi.Output<string>;
    subnetIds: pulumi.Output<string[]>;
    appSecurityGroupId?: pulumi.Output<string>;
    databaseSecurityGroupId?: pulumi.Output<string>;
    cacheSecurityGroupId?: pulumi.Output<string>;
    resourceGroupName?: pulumi.Output<string>;
    privateRangeName?: pulumi.Output<string>;
}

export interface DataOutputs {
    databaseEndpoint: pulumi.Output<string>;
    cacheEndpoint: pulumi.Output<string>;
    secretStoreId?: pulumi.Output<string>;
}

export interface AppOutputs {
    applicationId: pulumi.Output<string>;
    applicationEndpoint: pulumi.Output<string>;
}

export interface ObservabilityOutputs {
    observabilityId: pulumi.Output<string>;
}

export interface LayerOptions {
    name: string;
    environment: string;
    parent: pulumi.ComponentResource;
}

export interface NetworkOptions extends LayerOptions {}

export interface DataOptions extends LayerOptions {
    network: NetworkOutputs;
}

export interface AppOptions extends LayerOptions {
    network: NetworkOutputs;
    data: DataOutputs;
}

export interface ObservabilityOptions extends LayerOptions {
    app: AppOutputs;
    network: NetworkOutputs;
}