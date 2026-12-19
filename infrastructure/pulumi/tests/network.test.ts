import { expect } from "chai";
import * as pulumi from "@pulumi/pulumi";
import { setMocks } from "@pulumi/pulumi/runtime";
import { NetworkLayer } from "../stack";

const registrations: pulumi.runtime.MockResourceArgs[] = [];

class NetworkMocks implements pulumi.runtime.Mocks {
    newResource(args: pulumi.runtime.MockResourceArgs): { id: string; state: Record<string, unknown> } {
        registrations.push(args);
        return { id: `${args.name}-id`, state: args.inputs };
    }

    call(args: pulumi.runtime.MockCallArgs): Record<string, unknown> {
        return args.inputs;
    }
}

describe("AWS network layer", () => {
    before(() => setMocks("tessera", "test", false, new NetworkMocks()));

    it("registers the expected VPC, subnet, and security group resources", async () => {
        const parent = new pulumi.ComponentResource("tessera:test:Parent", "test-parent");
        const network = new NetworkLayer("test-network", "aws", "test", parent);
        await pulumi.all([network.networkId, network.subnetIds]).promise();

        const customResources = registrations.filter(resource => resource.custom);
        expect(customResources).to.have.length(7);
        expect(customResources.filter(resource => resource.type === "aws:ec2/vpc:Vpc")).to.have.length(1);
        expect(customResources.filter(resource => resource.type === "aws:ec2/subnet:Subnet")).to.have.length(3);
        expect(customResources.filter(resource => resource.type === "aws:ec2/securityGroup:SecurityGroup")).to.have.length(3);
    });

    it("allows database and cache ingress only from the application security group", async () => {
        const parent = new pulumi.ComponentResource("tessera:test:Parent", "rules-parent");
        const network = new NetworkLayer("rules-network", "aws", "test", parent);
        await pulumi.all([network.networkId, network.subnetIds]).promise();

        const groups = registrations.filter(resource => resource.type === "aws:ec2/securityGroup:SecurityGroup");
        const database = groups.find(resource => resource.name === "rules-network-database-sg");
        const cache = groups.find(resource => resource.name === "rules-network-cache-sg");
        const app = groups.find(resource => resource.name === "rules-network-app-sg");
        expect(database).to.exist;
        expect(cache).to.exist;
        expect(app).to.exist;

        const databaseIngress = database!.inputs.ingress as Array<Record<string, unknown>>;
        const cacheIngress = cache!.inputs.ingress as Array<Record<string, unknown>>;
        const appIngress = app!.inputs.ingress as Array<Record<string, unknown>>;
        expect(databaseIngress[0].fromPort).to.equal(5432);
        expect(databaseIngress[0].securityGroups).to.have.length(1);
        expect(databaseIngress[0].cidrBlocks).to.be.undefined;
        expect(cacheIngress[0].fromPort).to.equal(6379);
        expect(cacheIngress[0].securityGroups).to.have.length(1);
        expect(cacheIngress[0].cidrBlocks).to.be.undefined;
        expect(appIngress[0].cidrBlocks).to.deep.equal(["10.20.0.0/16"]);
    });
});