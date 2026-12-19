output "bucket_name" {
  description = "S3 bucket name to use with `pulumi login s3://<bucket>`"
  value       = aws_s3_bucket.pulumi_state.bucket
}