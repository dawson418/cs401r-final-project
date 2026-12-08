# Idle SageMaker domain. retention_policy Delete lets terraform destroy
# remove the hidden Studio EFS volume. VpcOnly keeps app traffic in the ML
# VPC. With NAT off, a Studio app cannot reach AWS APIs until NAT or VPC
# endpoints are added. This module does not launch an app.
# Provider 5.100 requires default_space_settings on the domain.

resource "aws_sagemaker_domain" "this" {
  domain_name             = "${var.project}-${var.environment}-domain"
  auth_mode               = "IAM"
  vpc_id                  = var.vpc_id
  subnet_ids              = var.subnet_ids
  app_network_access_type = "VpcOnly"

  default_user_settings {
    execution_role  = var.execution_role_arn
    security_groups = var.security_group_ids

    sharing_settings {
      notebook_output_option = "Disabled"
    }

    jupyter_lab_app_settings {
      default_resource_spec {
        instance_type = var.instance_type
      }
    }
  }

  default_space_settings {
    execution_role  = var.execution_role_arn
    security_groups = var.security_group_ids
  }

  retention_policy {
    home_efs_file_system = "Delete"
  }

  tags = {
    Name = "${var.project}-${var.environment}-domain"
  }
}

resource "aws_sagemaker_user_profile" "ml_engineer" {
  domain_id         = aws_sagemaker_domain.this.id
  user_profile_name = "MLEngineer"

  user_settings {
    execution_role = var.execution_role_arn
  }

  tags = {
    Name = "${var.project}-${var.environment}-MLEngineer"
  }
}
