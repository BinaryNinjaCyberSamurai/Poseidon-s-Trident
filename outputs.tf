output "connect" {
  description = "Run this and keep it open while you use the dashboard at http://localhost:8080."
  value       = "aws ssm start-session --region ${var.region} --target ${aws_instance.trident.id} --document-name AWS-StartPortForwardingSession --parameters portNumber=8080,localPortNumber=8080"
}

output "first_admin" {
  description = "Run this once, about 10 minutes after the first start. It shows the link that creates your admin account."
  value       = "aws ssm start-session --region ${var.region} --target ${aws_instance.trident.id} --document-name AWS-StartInteractiveCommand --parameters command='sudo docker logs trident'"
}
