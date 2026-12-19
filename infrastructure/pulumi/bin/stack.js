"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.TesseraStack = exports.ObservabilityLayer = exports.AppLayer = exports.DataLayer = exports.NetworkLayer = void 0;
const pulumi = require("@pulumi/pulumi");
const aws = require("./aws");
const gcp = require("./gcp");
const azure = require("./azure");
class NetworkLayer extends pulumi.ComponentResource {
    constructor(name, cloud, environment, parent) {
        super("tessera:layers:NetworkLayer", name, {}, { parent });
        const provider = providerFor(cloud);
        this.outputs = provider.createNetwork({ name, environment, parent: this });
        this.networkId = this.outputs.networkId;
        this.subnetIds = this.outputs.subnetIds;
        this.registerOutputs(this.outputs);
    }
}
exports.NetworkLayer = NetworkLayer;
class DataLayer extends pulumi.ComponentResource {
    constructor(name, cloud, environment, network, parent) {
        super("tessera:layers:DataLayer", name, {}, { parent });
        this.outputs = providerFor(cloud).createData({ name, environment, network, parent: this });
        this.databaseEndpoint = this.outputs.databaseEndpoint;
        this.cacheEndpoint = this.outputs.cacheEndpoint;
        this.registerOutputs(this.outputs);
    }
}
exports.DataLayer = DataLayer;
class AppLayer extends pulumi.ComponentResource {
    constructor(name, cloud, environment, network, data, parent) {
        super("tessera:layers:AppLayer", name, {}, { parent });
        this.outputs = providerFor(cloud).createApp({ name, environment, network, data, parent: this });
        this.applicationId = this.outputs.applicationId;
        this.applicationEndpoint = this.outputs.applicationEndpoint;
        this.registerOutputs(this.outputs);
    }
}
exports.AppLayer = AppLayer;
class ObservabilityLayer extends pulumi.ComponentResource {
    constructor(name, cloud, environment, app, network, parent) {
        super("tessera:layers:ObservabilityLayer", name, {}, { parent });
        const outputs = providerFor(cloud).createObservability({ name, environment, app, network, parent: this });
        this.observabilityId = outputs.observabilityId;
        this.registerOutputs(outputs);
    }
}
exports.ObservabilityLayer = ObservabilityLayer;
class TesseraStack extends pulumi.ComponentResource {
    constructor(name, args, opts) {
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
exports.TesseraStack = TesseraStack;
function providerFor(cloud) {
    switch (cloud) {
        case "aws": return aws;
        case "gcp": return gcp;
        case "azure": return azure;
    }
}
//# sourceMappingURL=stack.js.map