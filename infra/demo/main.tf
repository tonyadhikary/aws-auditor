# Deliberate problems to practise on. Run `terraform destroy` as soon as you are done.
terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"

  default_tags {
    tags = {
      Project = "aws-auditor-demo"
      Owner   = "demo"
    }
  }
}

data "aws_availability_zones" "available" {
  state = "available"

  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

# The auditor may delete this one.
resource "aws_ebs_volume" "allowed" {
  availability_zone = data.aws_availability_zones.available.names[0]
  size              = 1
  type              = "gp3"

  tags = {
    Name                = "auditor-demo-allowed"
    "auditor-allow-fix" = "true"
  }
}

# This one has no allow tag, so the auditor must refuse to delete it.
resource "aws_ebs_volume" "protected" {
  availability_zone = data.aws_availability_zones.available.names[0]
  size              = 1
  type              = "gp3"

  tags = { Name = "auditor-demo-protected" }
}

# No server uses this group, so its open rule does not expose anything.
resource "aws_security_group" "open_ssh" {
  name        = "auditor-demo-open-ssh"
  description = "Demo for aws-auditor. Never attach this to a server"

  tags = { "auditor-allow-fix" = "true" }
}

resource "aws_vpc_security_group_ingress_rule" "ssh" {
  security_group_id = aws_security_group.open_ssh.id
  description       = "Deliberately open for the demo"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = "0.0.0.0/0"
}
