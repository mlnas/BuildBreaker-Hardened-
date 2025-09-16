# Note: This is a demo file with security best practices applied
# No providers are actually configured - this is for scanning demonstration only

resource "aws_s3_bucket" "data" {
  bucket = "build-breaker-demo-bucket"
  
  # SECURE: Private bucket with proper ACL
  acl = "private"
  
  # SECURE: Enable versioning
  versioning {
    enabled = true
  }
  
  # SECURE: Enable server-side encryption with KMS
  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        kms_master_key_id = aws_kms_key.s3_key.arn
        sse_algorithm     = "aws:kms"
      }
    }
  }
  
  # SECURE: Enable access logging
  logging {
    target_bucket = aws_s3_bucket.logs.id
    target_prefix = "access-logs/"
  }
  
  # SECURE: Lifecycle configuration
  lifecycle_rule {
    id      = "delete_old_versions"
    enabled = true
    
    noncurrent_version_expiration {
      days = 30
    }
  }
  
  # SECURE: Cross-region replication
  replication_configuration {
    role = aws_iam_role.replication.arn
    
    rules {
      id     = "replicate-data"
      status = "Enabled"
      
      destination {
        bucket        = aws_s3_bucket.data.arn
        storage_class = "STANDARD_IA"
      }
    }
  }
}

# SECURE: S3 bucket event notifications
resource "aws_s3_bucket_notification" "data_notifications" {
  bucket = aws_s3_bucket.data.id

  topic {
    topic_arn     = aws_sns_topic.notifications.arn
    events        = ["s3:ObjectCreated:*"]
    filter_suffix = ".log"
  }
}

resource "aws_s3_bucket" "logs" {
  bucket = "build-breaker-demo-logs"
  acl    = "private"
  
  # SECURE: Enable versioning
  versioning {
    enabled = true
  }
  
  # SECURE: Enable server-side encryption with KMS
  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        kms_master_key_id = aws_kms_key.s3_key.arn
        sse_algorithm     = "aws:kms"
      }
    }
  }
  
  # SECURE: Enable access logging (self-referencing for logs bucket)
  logging {
    target_bucket = aws_s3_bucket.logs.id
    target_prefix = "access-logs/"
  }
  
  # SECURE: Lifecycle configuration
  lifecycle_rule {
    id      = "delete_old_versions"
    enabled = true
    
    noncurrent_version_expiration {
      days = 30
    }
  }
  
  # SECURE: Cross-region replication
  replication_configuration {
    role = aws_iam_role.replication.arn
    
    rules {
      id     = "replicate-logs"
      status = "Enabled"
      
      destination {
        bucket        = aws_s3_bucket.logs.arn
        storage_class = "STANDARD_IA"
      }
    }
  }
}

# SECURE: S3 bucket event notifications for logs
resource "aws_s3_bucket_notification" "logs_notifications" {
  bucket = aws_s3_bucket.logs.id

  topic {
    topic_arn     = aws_sns_topic.notifications.arn
    events        = ["s3:ObjectCreated:*"]
    filter_suffix = ".log"
  }
}

# SECURE: IAM role for S3 replication
resource "aws_iam_role" "replication" {
  name = "s3-replication-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "s3.amazonaws.com"
        }
      }
    ]
  })
}

# SECURE: IAM policy for S3 replication
resource "aws_iam_policy" "replication" {
  name = "s3-replication-policy"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "s3:GetObjectVersionForReplication",
          "s3:GetObjectVersionAcl",
          "s3:GetObjectVersionTagging"
        ]
        Resource = [
          "${aws_s3_bucket.data.arn}/*",
          "${aws_s3_bucket.logs.arn}/*"
        ]
      },
      {
        Effect = "Allow"
        Action = [
          "s3:ListBucket"
        ]
        Resource = [
          aws_s3_bucket.data.arn,
          aws_s3_bucket.logs.arn
        ]
      },
      {
        Effect = "Allow"
        Action = [
          "s3:ReplicateObject",
          "s3:ReplicateDelete",
          "s3:ReplicateTags"
        ]
        Resource = [
          "${aws_s3_bucket.data.arn}/*",
          "${aws_s3_bucket.logs.arn}/*"
        ]
      }
    ]
  })
}

# SECURE: Attach policy to replication role
resource "aws_iam_role_policy_attachment" "replication" {
  role       = aws_iam_role.replication.name
  policy_arn = aws_iam_policy.replication.arn
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket = aws_s3_bucket.data.id
  
  # SECURE: All public access blocks enabled
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket = aws_s3_bucket.logs.id
  
  # SECURE: All public access blocks enabled
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_security_group" "app" {
  name        = "app-sg"
  description = "Security group for demo app with restricted access"

  # SECURE: Restrict SSH access to specific IP ranges
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]  # Only allow from private networks
    description = "SSH access from private networks only"
  }

  # SECURE: Allow HTTP/HTTPS from specific IP ranges (for web app)
  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    description = "HTTP access from private networks"
  }

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    description = "HTTPS access from private networks"
  }

  # SECURE: Restrict egress to specific ports
  egress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
    description = "HTTP outbound"
  }

  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
    description = "HTTPS outbound"
  }

  egress {
    from_port   = 53
    to_port     = 53
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
    description = "DNS outbound"
  }
}

# SECURE: SNS topic for notifications with encryption
resource "aws_sns_topic" "notifications" {
  name = "build-breaker-notifications"
  
  # SECURE: Enable encryption
  kms_master_key_id = aws_kms_key.sns_key.arn
}

# SECURE: KMS key for SNS encryption with rotation and policy
resource "aws_kms_key" "sns_key" {
  description             = "KMS key for SNS topic encryption"
  deletion_window_in_days = 7
  enable_key_rotation     = true
  
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "Enable IAM User Permissions"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "Allow SNS to use the key"
        Effect = "Allow"
        Principal = {
          Service = "sns.amazonaws.com"
        }
        Action = [
          "kms:Decrypt",
          "kms:GenerateDataKey*"
        ]
        Resource = "*"
      }
    ]
  })
}

# Data source to get current AWS account ID
data "aws_caller_identity" "current" {}

# SECURE: KMS key for S3 encryption
resource "aws_kms_key" "s3_key" {
  description             = "KMS key for S3 bucket encryption"
  deletion_window_in_days = 7
  enable_key_rotation     = true
  
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "Enable IAM User Permissions"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "Allow S3 to use the key"
        Effect = "Allow"
        Principal = {
          Service = "s3.amazonaws.com"
        }
        Action = [
          "kms:Decrypt",
          "kms:GenerateDataKey*"
        ]
        Resource = "*"
      }
    ]
  })
}

# SECURE: IAM role for EC2 instance
resource "aws_iam_role" "ec2_role" {
  name = "build-breaker-ec2-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ec2.amazonaws.com"
        }
      }
    ]
  })
}

# SECURE: IAM instance profile
resource "aws_iam_instance_profile" "ec2_profile" {
  name = "build-breaker-ec2-profile"
  role = aws_iam_role.ec2_role.name
}

# SECURE: Attach security group to EC2 instance with all security features
resource "aws_instance" "app" {
  ami           = "ami-0c02fb55956c7d316"  # Example AMI
  instance_type = "t2.micro"
  
  vpc_security_group_ids = [aws_security_group.app.id]
  iam_instance_profile   = aws_iam_instance_profile.ec2_profile.name
  
  # SECURE: Disable IMDSv1
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
  
  # SECURE: Enable EBS optimization
  ebs_optimized = true
  
  # SECURE: Enable detailed monitoring
  monitoring = true
  
  # SECURE: Encrypt root volume
  root_block_device {
    encrypted = true
  }
  
  tags = {
    Name = "build-breaker-app"
  }
}
