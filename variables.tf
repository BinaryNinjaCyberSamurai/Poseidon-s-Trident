variable "region" {
  description = "The AWS region to use."
  type        = string
  default     = "us-east-1"
}

variable "instance_type" {
  description = "The size of the machine, with 2 GB of memory or more. Changing between Intel (t3) and ARM (t4g) later replaces the machine and its data."
  type        = string
  default     = "t3.small"
}

variable "trident_version" {
  description = "The branch or tag of Poseidon's Trident to install."
  type        = string
  default     = "main"

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9._/-]*$", var.trident_version))
    error_message = "Use the name of a branch or tag."
  }
}

variable "alert_email" {
  description = "Who gets an email when the machine has a problem or GuardDuty finds something. AWS asks them to confirm first."
  type        = string
  default     = ""
}

variable "turn_on_guardduty" {
  description = "Turn on Amazon GuardDuty in this region. Leave it off if the account already uses it."
  type        = bool
  default     = false
}
