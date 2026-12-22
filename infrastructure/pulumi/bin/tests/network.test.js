"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const chai_1 = require("chai");
const pulumi = require("@pulumi/pulumi");
const runtime_1 = require("@pulumi/pulumi/runtime");
const stack_1 = require("../stack");
const registrations = [];
class NetworkMocks {
    newResource(args) {
        registrations.push(args);
        return { id: `${args.name}-id`, state: args.inputs };
    }
    call(args) {
        return args.inputs;
    }
}
describe("AWS network layer", () => {
    before(async () => { await (0, runtime_1.setMocks)(new NetworkMocks(), "tessera", "test", false); });
    it("registers the expected VPC, subnet, and security group resources", async () => {
        const parent = new pulumi.ComponentResource("tessera:test:Parent", "test-parent");
        const network = new stack_1.NetworkLayer("test-network", "aws", "test", parent);
        await pulumi.all([network.networkId, network.subnetIds]);
        const customResources = registrations.filter(resource => ["aws:ec2/vpc:Vpc", "aws:ec2/subnet:Subnet", "aws:ec2/securityGroup:SecurityGroup"]
            .includes(resource.type));
        (0, chai_1.expect)(customResources).to.have.length(7);
        (0, chai_1.expect)(customResources.filter(resource => resource.type === "aws:ec2/vpc:Vpc")).to.have.length(1);
        (0, chai_1.expect)(customResources.filter(resource => resource.type === "aws:ec2/subnet:Subnet")).to.have.length(3);
        (0, chai_1.expect)(customResources.filter(resource => resource.type === "aws:ec2/securityGroup:SecurityGroup")).to.have.length(3);
    });
    it("allows database and cache ingress only from the application security group", async () => {
        const parent = new pulumi.ComponentResource("tessera:test:Parent", "rules-parent");
        const network = new stack_1.NetworkLayer("rules-network", "aws", "test", parent);
        await pulumi.all([network.networkId, network.subnetIds]);
        const groups = registrations.filter(resource => resource.type === "aws:ec2/securityGroup:SecurityGroup");
        const database = groups.find(resource => resource.name === "rules-network-database-sg");
        const cache = groups.find(resource => resource.name === "rules-network-cache-sg");
        const app = groups.find(resource => resource.name === "rules-network-app-sg");
        (0, chai_1.expect)(database).to.exist;
        (0, chai_1.expect)(cache).to.exist;
        (0, chai_1.expect)(app).to.exist;
        const databaseIngress = database.inputs.ingress;
        const cacheIngress = cache.inputs.ingress;
        const appIngress = app.inputs.ingress;
        (0, chai_1.expect)(databaseIngress[0].fromPort).to.equal(5432);
        (0, chai_1.expect)(databaseIngress[0].securityGroups).to.have.length(1);
        (0, chai_1.expect)(databaseIngress[0].cidrBlocks).to.be.undefined;
        (0, chai_1.expect)(cacheIngress[0].fromPort).to.equal(6379);
        (0, chai_1.expect)(cacheIngress[0].securityGroups).to.have.length(1);
        (0, chai_1.expect)(cacheIngress[0].cidrBlocks).to.be.undefined;
        (0, chai_1.expect)(appIngress[0].cidrBlocks).to.deep.equal(["10.20.0.0/16"]);
    });
});
//# sourceMappingURL=network.test.js.map