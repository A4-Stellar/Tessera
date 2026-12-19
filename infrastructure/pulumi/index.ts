import * as pulumi from "@pulumi/pulumi";
import { CloudProvider, TesseraStack } from "./stack";

const config = new pulumi.Config();
const cloud = config.require("cloud");

if (cloud !== "aws" && cloud !== "gcp" && cloud !== "azure") {
    throw new Error(`Unsupported cloud provider "${cloud}". Use aws, gcp, or azure.`);
}

const stack = new TesseraStack("tessera", {
    cloud: cloud as CloudProvider,
    environment: pulumi.getStack(),
});

export const cloudProvider = stack.cloud;
export const environment = stack.environment;
export const networkId = stack.network.networkId;
export const databaseEndpoint = stack.data.databaseEndpoint;
export const cacheEndpoint = stack.data.cacheEndpoint;
export const applicationId = stack.app.applicationId;
export const applicationEndpoint = stack.app.applicationEndpoint;
export const observabilityId = stack.observability.observabilityId;
