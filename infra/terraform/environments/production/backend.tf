terraform {
  required_version = ">= 1.7.0"

  backend "s3" {
    # Supply via -backend-config or CI environment (dedicated production state bucket & lock table).
    bucket         = "REPLACE_WITH_KAVACH_PROD_TFSTATE_BUCKET"
    key            = "production/terraform.tfstate"
    region         = "ap-southeast-1"
    dynamodb_table = "kavach-prod-tfstate-lock"
    encrypt        = true
  }
}
