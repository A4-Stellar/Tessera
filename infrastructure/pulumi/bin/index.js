"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.observabilityId = exports.applicationEndpoint = exports.applicationId = exports.cacheEndpoint = exports.databaseEndpoint = exports.networkId = exports.environment = exports.cloudProvider = void 0;
const pulumi = require("@pulumi/pulumi");
const stack_1 = require("./stack");
const config = new pulumi.Config();
const cloud = config.require("cloud");
if (cloud !== "aws" && cloud !== "gcp" && cloud !== "azure") {
    throw new Error(`Unsupported cloud provider "${cloud}". Use aws, gcp, or azure.`);
}
const stack = new stack_1.TesseraStack("tessera", {
    cloud: cloud,
    environment: pulumi.getStack(),
});
exports.cloudProvider = stack.cloud;
exports.environment = stack.environment;
exports.networkId = stack.network.networkId;
exports.databaseEndpoint = stack.data.databaseEndpoint;
exports.cacheEndpoint = stack.data.cacheEndpoint;
exports.applicationId = stack.app.applicationId;
exports.applicationEndpoint = stack.app.applicationEndpoint;
exports.observabilityId = stack.observability.observabilityId;
//# sourceMappingURL=index.js.map