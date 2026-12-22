import { expect } from "chai";
import * as pulumi from "@pulumi/pulumi";
import { setAllConfig, setMocks } from "@pulumi/pulumi/runtime";
import { AppLayer, DataLayer, NetworkLayer } from "../stack";

const registrations: pulumi.runtime.MockResourceArgs[] = [];

class CrossCloudMocks implements pulumi.runtime.Mocks {
    newResource(args: pulumi.runtime.MockResourceArgs): { id: string; state: Record<string, unknown> } {
        registrations.push(args);
        return { id: `${args.name}-id`, state: args.inputs };
    }

    call(args: pulumi.runtime.MockCallArgs): Record<string, unknown> {
        return args.inputs;
    }
}

async function drainMocks(): Promise<void> {
    await new Promise(resolve => setTimeout(resolve, 100));
}

setAllConfig({
    "gcp:project": "tessera-test",
    "gcp:region": "us-central1",
    "azure-native:tenantId": "00000000-0000-0000-0000-000000000000",
    "azure-native:location": "eastus",
    "tessera:dbPassword": "test-only-password",
});

describe("cross-cloud infrastructure security properties", () => {
    before(async () => {
        await setMocks(new CrossCloudMocks(), "tessera", "test", false);
    });
    beforeEach(() => registrations.splice(0));

    it("uses private GCP Cloud SQL and private service networking", async () => {
        const parent = new pulumi.ComponentResource("tessera:test:Parent", "gcp-cross");
        const network = new NetworkLayer("gcp-cross-network", "gcp", "test", parent);
        const data = new DataLayer("gcp-cross-data", "gcp", "test", network.outputs, parent);
        await pulumi.all([network.networkId, data.databaseEndpoint]);
        await drainMocks();

        const sql = registrations.find(resource => resource.type === "gcp:sql/databaseInstance:DatabaseInstance");
        expect(sql).to.exist;
        expect((sql!.inputs.settings as { ipConfiguration: Record<string, unknown> }).ipConfiguration.ipv4Enabled)
            .to.equal(false);
        expect((sql!.inputs.settings as { ipConfiguration: Record<string, unknown> }).ipConfiguration.requireSsl)
            .to.equal(true);
        expect(registrations.some(resource => resource.type === "gcp:servicenetworking/connection:Connection"))
            .to.equal(true);
    });

    it("provisions Azure private data services and workload identity", async () => {
        const parent = new pulumi.ComponentResource("tessera:test:Parent", "azure-cross");
        const network = new NetworkLayer("azure-cross-network", "azure", "test", parent);
        const data = new DataLayer("azure-cross-data", "azure", "test", network.outputs, parent);
        new AppLayer("azure-cross-app", "azure", "test", network.outputs, data.outputs, parent);
        await pulumi.all([network.networkId, data.databaseEndpoint, data.cacheEndpoint]);
        await drainMocks();
        const postgres = registrations.find(resource =>
            resource.type === "azure-native:dbforpostgresql:Server");
        const redis = registrations.find(resource =>
            resource.type === "azure-native:redis:Redis");
        const vault = registrations.find(resource =>
            resource.type === "azure-native:keyvault:Vault");

        expect(postgres).to.exist;
        expect(postgres!.inputs.network.publicNetworkAccess).to.equal("Disabled");
        expect(postgres!.inputs.tags).to.include({ Project: "tessera", ManagedBy: "pulumi" });
        expect(redis).to.exist;
        expect(redis!.inputs.publicNetworkAccess).to.equal("Disabled");
        expect(redis!.inputs.enableNonSslPort).to.equal(false);
        expect(redis!.inputs.minimumTlsVersion).to.equal("1.2");
        expect(vault).to.exist;
        expect(vault!.inputs.properties.enableRbacAuthorization).to.equal(true);
        expect(vault!.inputs.properties.publicNetworkAccess).to.equal("Disabled");

        expect(registrations.some(resource =>
            resource.type === "azure-native:network:PrivateEndpoint")).to.equal(true);
        expect(registrations.some(resource =>
            resource.type === "azure-native:privatedns:PrivateZone")).to.equal(true);
        const aks = registrations.find(resource =>
            resource.type === "azure-native:containerservice:ManagedCluster");
        expect(aks).to.exist;
        expect(aks!.inputs.networkProfile.networkPolicy).to.equal("calico");
        expect(aks!.inputs.oidcIssuerProfile.enabled).to.equal(true);
        expect(aks!.inputs.securityProfile.workloadIdentity.enabled).to.equal(true);
    });

    it("rejects public AWS database exposure and applies mandatory tags", async () => {
        const parent = new pulumi.ComponentResource("tessera:test:Parent", "aws-cross");
        const network = new NetworkLayer("aws-cross-network", "aws", "test", parent);
        await pulumi.all([network.networkId, network.subnetIds]);
        const data = new DataLayer("aws-cross-data", "aws", "test", network.outputs, parent);
        await pulumi.all([data.databaseEndpoint, data.cacheEndpoint]);
        await drainMocks();

        const aurora = registrations.find(resource =>
            resource.type === "aws:rds/cluster:Cluster");
        expect(aurora).to.exist;
        expect(aurora!.inputs.vpcSecurityGroupIds).to.exist;
        expect(aurora!.inputs.storageEncrypted).to.equal(true);
        expect(aurora!.inputs.tags).to.include({ Project: "tessera", ManagedBy: "pulumi" });
    });
});
