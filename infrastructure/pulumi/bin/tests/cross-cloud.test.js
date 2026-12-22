"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const chai_1 = require("chai");
const pulumi = require("@pulumi/pulumi");
const runtime_1 = require("@pulumi/pulumi/runtime");
const stack_1 = require("../stack");
const registrations = [];
class CrossCloudMocks {
    newResource(args) {
        registrations.push(args);
        return { id: `${args.name}-id`, state: args.inputs };
    }
    call(args) {
        return args.inputs;
    }
}
async function drainMocks() {
    await new Promise(resolve => setTimeout(resolve, 100));
}
(0, runtime_1.setAllConfig)({
    "gcp:project": "tessera-test",
    "gcp:region": "us-central1",
    "azure-native:tenantId": "00000000-0000-0000-0000-000000000000",
    "azure-native:location": "eastus",
    "tessera:dbPassword": "test-only-password",
});
describe("cross-cloud infrastructure security properties", () => {
    before(async () => {
        await (0, runtime_1.setMocks)(new CrossCloudMocks(), "tessera", "test", false);
    });
    beforeEach(() => registrations.splice(0));
    it("uses private GCP Cloud SQL and private service networking", async () => {
        const parent = new pulumi.ComponentResource("tessera:test:Parent", "gcp-cross");
        const network = new stack_1.NetworkLayer("gcp-cross-network", "gcp", "test", parent);
        const data = new stack_1.DataLayer("gcp-cross-data", "gcp", "test", network.outputs, parent);
        await pulumi.all([network.networkId, data.databaseEndpoint]);
        await drainMocks();
        const sql = registrations.find(resource => resource.type === "gcp:sql/databaseInstance:DatabaseInstance");
        (0, chai_1.expect)(sql).to.exist;
        (0, chai_1.expect)(sql.inputs.settings.ipConfiguration.ipv4Enabled)
            .to.equal(false);
        (0, chai_1.expect)(sql.inputs.settings.ipConfiguration.requireSsl)
            .to.equal(true);
        (0, chai_1.expect)(registrations.some(resource => resource.type === "gcp:servicenetworking/connection:Connection"))
            .to.equal(true);
    });
    it("provisions Azure private data services and workload identity", async () => {
        const parent = new pulumi.ComponentResource("tessera:test:Parent", "azure-cross");
        const network = new stack_1.NetworkLayer("azure-cross-network", "azure", "test", parent);
        const data = new stack_1.DataLayer("azure-cross-data", "azure", "test", network.outputs, parent);
        new stack_1.AppLayer("azure-cross-app", "azure", "test", network.outputs, data.outputs, parent);
        await pulumi.all([network.networkId, data.databaseEndpoint, data.cacheEndpoint]);
        await drainMocks();
        const postgres = registrations.find(resource => resource.type === "azure-native:dbforpostgresql:Server");
        const redis = registrations.find(resource => resource.type === "azure-native:redis:Redis");
        const vault = registrations.find(resource => resource.type === "azure-native:keyvault:Vault");
        (0, chai_1.expect)(postgres).to.exist;
        (0, chai_1.expect)(postgres.inputs.network.publicNetworkAccess).to.equal("Disabled");
        (0, chai_1.expect)(postgres.inputs.tags).to.include({ Project: "tessera", ManagedBy: "pulumi" });
        (0, chai_1.expect)(redis).to.exist;
        (0, chai_1.expect)(redis.inputs.publicNetworkAccess).to.equal("Disabled");
        (0, chai_1.expect)(redis.inputs.enableNonSslPort).to.equal(false);
        (0, chai_1.expect)(redis.inputs.minimumTlsVersion).to.equal("1.2");
        (0, chai_1.expect)(vault).to.exist;
        (0, chai_1.expect)(vault.inputs.properties.enableRbacAuthorization).to.equal(true);
        (0, chai_1.expect)(vault.inputs.properties.publicNetworkAccess).to.equal("Disabled");
        (0, chai_1.expect)(registrations.some(resource => resource.type === "azure-native:network:PrivateEndpoint")).to.equal(true);
        (0, chai_1.expect)(registrations.some(resource => resource.type === "azure-native:privatedns:PrivateZone")).to.equal(true);
        const aks = registrations.find(resource => resource.type === "azure-native:containerservice:ManagedCluster");
        (0, chai_1.expect)(aks).to.exist;
        (0, chai_1.expect)(aks.inputs.networkProfile.networkPolicy).to.equal("calico");
        (0, chai_1.expect)(aks.inputs.oidcIssuerProfile.enabled).to.equal(true);
        (0, chai_1.expect)(aks.inputs.securityProfile.workloadIdentity.enabled).to.equal(true);
    });
    it("rejects public AWS database exposure and applies mandatory tags", async () => {
        const parent = new pulumi.ComponentResource("tessera:test:Parent", "aws-cross");
        const network = new stack_1.NetworkLayer("aws-cross-network", "aws", "test", parent);
        await pulumi.all([network.networkId, network.subnetIds]);
        const data = new stack_1.DataLayer("aws-cross-data", "aws", "test", network.outputs, parent);
        await pulumi.all([data.databaseEndpoint, data.cacheEndpoint]);
        await drainMocks();
        const aurora = registrations.find(resource => resource.type === "aws:rds/cluster:Cluster");
        (0, chai_1.expect)(aurora).to.exist;
        (0, chai_1.expect)(aurora.inputs.vpcSecurityGroupIds).to.exist;
        (0, chai_1.expect)(aurora.inputs.storageEncrypted).to.equal(true);
        (0, chai_1.expect)(aurora.inputs.tags).to.include({ Project: "tessera", ManagedBy: "pulumi" });
    });
});
//# sourceMappingURL=cross-cloud.test.js.map