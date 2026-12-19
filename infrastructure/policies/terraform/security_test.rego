# Unit tests for security.rego. Run with: conftest verify --policy infrastructure/policies/terraform
package main

import rego.v1

# Helper: a plan containing one resource change with the given type and "after" values.
plan(rtype, after) := {"resource_changes": [{"address": "x.y", "type": rtype, "change": {"after": after}}]}

# Negative: an insecure SG rule must fail.
test_open_postgres_fails if {
	count(deny) > 0 with input as {"resource_changes": [{
		"address": "aws_security_group_rule.db",
		"type": "aws_security_group_rule",
		"change": {"after": {"type": "ingress", "from_port": 5432, "to_port": 5432, "cidr_blocks": ["0.0.0.0/0"]}},
	}]}
}

test_open_redis_vpc_rule_fails if {
	count(deny) > 0 with input as plan("aws_vpc_security_group_ingress_rule", {"from_port": 6379, "to_port": 6379, "cidr_ipv4": "0.0.0.0/0"})
}

# Positive: private CIDR on DB port passes.
test_private_db_ingress_passes if {
	count(deny) == 0 with input as plan("aws_vpc_security_group_ingress_rule", {"from_port": 5432, "to_port": 5432, "cidr_ipv4": "10.0.0.0/16"})
}

# Negative: unencrypted RDS cluster fails.
test_unencrypted_rds_fails if {
	count(deny) > 0 with input as plan("aws_rds_cluster", {"storage_encrypted": false, "kms_key_id": null})
}

# Positive: CMK-encrypted RDS cluster passes.
test_cmk_rds_passes if {
	count(deny) == 0 with input as plan("aws_rds_cluster", {"storage_encrypted": true, "kms_key_id": "arn:aws:kms:eu-west-1:111122223333:key/abc"})
}

# Negative: EC2 with optional IMDS tokens fails.
test_imdsv1_instance_fails if {
	count(deny) > 0 with input as plan("aws_instance", {"metadata_options": [{"http_tokens": "optional"}]})
}

# Positive: IMDSv2-required instance passes.
test_imdsv2_instance_passes if {
	count(deny) == 0 with input as plan("aws_instance", {"metadata_options": [{"http_tokens": "required"}]})
}

# Negative: HTTPS listener with old TLS policy fails.
test_legacy_tls_listener_fails if {
	count(deny) > 0 with input as plan("aws_lb_listener", {"protocol": "HTTPS", "ssl_policy": "ELBSecurityPolicy-2016-08"})
}

# Positive: TLS 1.3 listener passes.
test_tls13_listener_passes if {
	count(deny) == 0 with input as plan("aws_lb_listener", {"protocol": "HTTPS", "ssl_policy": "ELBSecurityPolicy-TLS13-1-2-2021-06"})
}
