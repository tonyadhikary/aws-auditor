output "scanner_function" {
  value = aws_lambda_function.scanner.function_name
}

output "findings_table" {
  value = aws_dynamodb_table.findings.name
}
