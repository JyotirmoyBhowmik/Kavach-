terraform {
  required_version = ">= 1.7.0"

  backend "s3" {
    # Supply via -backend-config or CI environment (separate bucket/key from production).
    bucket         = "REPLACE_WITH_KAVACH_STAGING_TFSTATE_BUCKET"
    key            = "staging/terraform.tfstate"
    region         = "ap-southeast-1"
    dynamodb_table = "kavach-staging-tfstate-lock"
    encrypt        = true
  }
}
