# AWS Serverless Security Monitoring & Threat Detection

## Project Overview

A cloud-native security monitoring system built on AWS to receive authenticated security events, classify potential threats, calculate risk scores, and automatically notify administrators of critical security incidents.

This project demonstrates cloud security, identity and access management, serverless computing, API protection, and automated security monitoring.

## Architecture

```text
IAM User + MFA
       |
       v
AWS STS Temporary Credentials
       |
       v
Amazon API Gateway (IAM + SigV4)
       |
       v
AWS Lambda Threat Detection
       |
       v
Amazon CloudWatch Logs
       |
       v
Metric Filter and Alarm
       |
       v
Amazon SNS Email Notification
```

## Technologies Used

- AWS Lambda
- Amazon API Gateway
- AWS Identity and Access Management (IAM)
- AWS Security Token Service (STS)
- Amazon CloudWatch
- Amazon SNS
- AWS CloudShell
- Python 3.13
- Bash and cURL
- JSON

## Security Controls

- Least-privilege IAM role permissions
- Multi-factor authentication (MFA)
- MFA-enforced role assumption
- Temporary STS credentials with a 15-minute session
- AWS Signature Version 4 authentication
- API request throttling
- Unauthorized request rejection
- Centralized security event logging
- Automated critical threat notifications

## Threat Detection Logic

| Security Event | Severity | Risk Score |
|---|---|---:|
| Normal or unclassified activity | LOW | 0 |
| Failed authentication attempt | MEDIUM | 40 |
| Suspicious endpoint probing | HIGH | 75 |
| Five or more reported failed attempts | HIGH | 80 |
| Ten or more reported failed attempts | CRITICAL | 100 |

## Security Testing Results

| Test | Result |
|---|---|
| MFA-protected role assumption | Successful |
| Temporary STS authentication | Successful |
| Authenticated API request | HTTP 200 |
| API throttling | HTTP 429 |
| Unauthenticated API request | HTTP 403 |
| Simulated brute-force event | CRITICAL |
| Critical event risk score | 100/100 |
| CloudWatch alarm activation | Successful |
| SNS email notification | Received |

## Implementation Evidence

### 1. IAM Role Permissions

![IAM Role](screenshots/01-iam-role-policy.png)

### 2. Multi-Factor Authentication

![MFA](screenshots/02-mfa-assigned.png)

### 3. MFA-Enforced Trust Policy

![Trust Policy](screenshots/03-mfa-trust-policy.png)

### 4. API Throttling

![API Throttling](screenshots/04-api-throttling.png)

### 5. Centralized Logging

![CloudWatch Logs](screenshots/05-cloudwatch-log-groups.png)

### 6. Authenticated Critical Threat Detection

![Threat Detection](screenshots/06-authenticated-critical-event.png)

### 7. CloudWatch Alarm

![CloudWatch Alarm](screenshots/07-cloudwatch-alarm.png)

### 8. Automated Email Notification

![SNS Notification](screenshots/08-sns-email-notification.png)

### 9. Unauthorized Request Rejection

![Unauthorized Request](screenshots/09-unauthenticated-request-denied.png)

## Repository Structure

```text
aws-serverless-security-monitoring/
├── lambda/
│   └── security-threat-detector.py
├── policies/
│   ├── api-invoke-policy.json
│   └── trust-policy.json
├── screenshots/
├── .gitignore
└── README.md
```

## Skills Demonstrated

- Cloud security engineering
- Identity and access management
- Serverless architecture
- API security
- Security event classification
- Risk scoring
- Security monitoring and alerting
- Least-privilege access control
- Security testing and troubleshooting

## Project Scope

This project was developed as a cybersecurity lab using controlled, simulated security events. The detection engine classifies submitted event data rather than independently tracking authentication failures across sessions.

IAM policy files contain sanitized placeholders for documentation purposes.

## Author

**Solekhdzhon Khuseynov**

Computer Systems Technology — Network & Security

GitHub: [Solehjon-K05](https://github.com/Solehjon-K05)