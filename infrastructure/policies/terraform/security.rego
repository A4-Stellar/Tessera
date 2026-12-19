# Policy gates for `terraform show -json <plan>` output.
# Run with: conftest test --policy infrastructure/policies/terraform <plan.json>
package main

import rego.v1

# Ports that must never be reachable from 0.0.0.0/0 (Postgres, MySQL, Redis, etcd client/peer).
sensitive_ports := {5432, 3306, 6379, 2379, 2380}

# Approved TLS 1.3-capable ALB/NLB security policies.
tls13_policies := {
	"ELBSecurityPolicy-TLS13-1-2-2021-06",
	"ELBSecurityPolicy-TLS13-1-3-2021-06",
	"ELBSecurityPolicy-TLS13-1-2-Res-2021-06",
}

planned(rc) := object.get(rc, ["change", "after"], {})

# Flatten every ingress rule (standalone rule resources and inline blocks) into {from, to, cidr}.
ingress_rules contains rule if {
	some rc in input.resource_changes
	rc.type == "aws_security_group_rule"
	planned(rc).type == "ingress"
	rule := {
		"address": rc.address,
		"from": planned(rc).from_port,
		"to": planned(rc).to_port,
		"cidrs": object.get(planned(rc), "cidr_blocks", []),
	}
}

ingress_rules contains rule if {
	some rc in input.resource_changes
	rc.type == "aws_vpc_security_group_ingress_rule"
	rule := {
		"address": rc.address,
		"from": planned(rc).from_port,
		"to": planned(rc).to_port,
		"cidrs": [object.get(planned(rc), "cidr_ipv4", "")],
	}
}

ingress_rules contains rule if {
	some rc in input.resource_changes
	rc.type == "aws_security_group"
	some block in object.get(planned(rc), "ingress", [])
	rule := {
		"address": rc.address,
		"from": block.from_port,
		"to": block.to_port,
		"cidrs": object.get(block, "cidr_blocks", []),
	}
}

deny contains msg if {
	some rule in ingress_rules
	some port in sensitive_ports
	rule.from <= port
	port <= rule.to
	"0.0.0.0/0" in rule.cidrs
	msg := sprintf("%s: port %d must not be open to 0.0.0.0/0", [rule.address, port])
}

# Encryption at rest with a customer-managed KMS key on RDS.
deny contains msg if {
	some rc in input.resource_changes
	rc.type in {"aws_rds_cluster", "aws_db_instance"}
	after := planned(rc)
	not after.storage_encrypted
	msg := sprintf("%s: storage_encrypted must be true", [rc.address])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type in {"aws_rds_cluster", "aws_db_instance"}
	after := planned(rc)
	not after.kms_key_id
	msg := sprintf("%s: kms_key_id (CMK) is required", [rc.address])
}

# Encryption at rest with a CMK on S3 buckets (SSE-KMS via server-side encryption configuration).
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_server_side_encryption_configuration"
	some rule in planned(rc).rule
	rule.apply_server_side_encryption_by_default.sse_algorithm != "aws:kms"
	msg := sprintf("%s: S3 encryption must use aws:kms", [rc.address])
}

# IMDSv2 only on EC2 instances and launch templates.
deny contains msg if {
	some rc in input.resource_changes
	rc.type in {"aws_instance", "aws_launch_template"}
	opts := object.get(planned(rc), "metadata_options", [])
	count(opts) == 0
	msg := sprintf("%s: metadata_options with http_tokens=required is missing (IMDSv2)", [rc.address])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type in {"aws_instance", "aws_launch_template"}
	some opts in object.get(planned(rc), "metadata_options", [])
	opts.http_tokens != "required"
	msg := sprintf("%s: http_tokens must be required (IMDSv2)", [rc.address])
}

# TLS 1.3 on HTTPS listeners.
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_lb_listener"
	after := planned(rc)
	after.protocol == "HTTPS"
	not after.ssl_policy in tls13_policies
	msg := sprintf("%s: ssl_policy must be a TLS 1.3 policy", [rc.address])
}
