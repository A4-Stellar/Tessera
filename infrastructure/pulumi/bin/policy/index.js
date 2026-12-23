"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const policy_1 = require("@pulumi/policy");
new policy_1.PolicyPack("tessera-cross-cloud", {
    policies: [
        {
            name: "managed-data-private-and-encrypted",
            description: "Managed databases and caches must disable public access and enforce encryption.",
            enforcementLevel: "mandatory",
            validateResource(args, reportViolation) {
                const props = args.props;
                if (args.type === "azure-native:dbforpostgresql:Server") {
                    if (props.network?.publicNetworkAccess !== "Disabled") {
                        reportViolation("Azure PostgreSQL Flexible Server must disable public network access.");
                    }
                }
                if (args.type === "azure-native:redis:Redis") {
                    if (props.publicNetworkAccess !== "Disabled") {
                        reportViolation("Azure Redis must disable public network access.");
                    }
                    if (props.enableNonSslPort !== false || props.minimumTlsVersion !== "1.2") {
                        reportViolation("Azure Redis must disable the non-TLS port and require TLS 1.2.");
                    }
                }
                if (args.type === "gcp:sql/databaseInstance:DatabaseInstance") {
                    if (props.settings?.ipConfiguration?.ipv4Enabled !== false) {
                        reportViolation("GCP Cloud SQL must not enable a public IPv4 address.");
                    }
                    if (props.settings?.ipConfiguration?.requireSsl !== true) {
                        reportViolation("GCP Cloud SQL must require SSL.");
                    }
                }
            },
        },
        {
            name: "kubernetes-workload-identity",
            description: "Azure AKS must use Calico and workload identity.",
            enforcementLevel: "mandatory",
            validateResource(args, reportViolation) {
                const props = args.props;
                if (args.type === "azure-native:containerservice:ManagedCluster") {
                    if (props.networkProfile?.networkPolicy !== "calico") {
                        reportViolation("Azure AKS must enable the Calico network policy.");
                    }
                    if (props.securityProfile?.workloadIdentity?.enabled !== true ||
                        props.oidcIssuerProfile?.enabled !== true) {
                        reportViolation("Azure AKS must enable OIDC and workload identity.");
                    }
                }
            },
        },
        {
            name: "required-compliance-tags",
            description: "Managed and application resources must carry required organizational tags.",
            enforcementLevel: "mandatory",
            validateResource(args, reportViolation) {
                const taggedTypes = new Set([
                    "aws:rds/cluster:Cluster",
                    "azure-native:resources:ResourceGroup",
                    "azure-native:dbforpostgresql:Server",
                    "azure-native:redis:Redis",
                    "azure-native:keyvault:Vault",
                    "azure-native:containerservice:ManagedCluster",
                    "gcp:redis/instance:Instance",
                ]);
                if (!taggedTypes.has(args.type))
                    return;
                const props = args.props;
                const tags = props.tags ?? props.labels;
                const projectTag = tags?.Project ?? tags?.project;
                const managedTag = tags?.ManagedBy ?? tags?.managed_by;
                if (!projectTag || !managedTag) {
                    reportViolation(`${args.type} ${args.name} must contain Project and ManagedBy tags.`);
                }
            },
        },
    ],
});
//# sourceMappingURL=index.js.map