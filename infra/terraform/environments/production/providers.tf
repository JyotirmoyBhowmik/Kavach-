terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "kavach"
      Environment = "production"
      ManagedBy   = "terraform"
    }
  }
}

# Required by AWS WAFv2 scope=CLOUDFRONT.
provider "aws" {
  alias  = "us_east_1"
  region = "us-east-1"

  default_tags {
    tags = {
      Project     = "kavach"
      Environment = "production"
      ManagedBy   = "terraform"
    }
  }
}
