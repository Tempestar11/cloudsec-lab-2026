# Cloud Security Lab: Detecting and Remediating a Public S3 Bucket Exposure

## Introduction

Public cloud storage buckets are one of the common causes of data leaks in the cloud. A single misconfigured Access Control List (ACL) or bucket policy can expose sensitive files to anyone on the internet, often without the organization's knowledge. This lab simulates the full lifecycle of that scenario: deliberately creating a public S3 bucket, detecting the misconfiguration using an open-source Cloud Security Posture Management (CSPM) tool, remediating the exposure, and implementing preventive controls to stop it from happening again.

The goal is not just to click buttons in a console, but to demonstrate a professional workflow: **create → detect → investigate → remediate → prevent**.

## Technology Involved

| Technology | Role in This Lab |
| :--- | :--- |
| **AWS S3** | The cloud storage service where the misconfiguration is created. |
| **AWS CLI** | Used to create the bucket, upload a test file, modify ACLs, and apply remediation commands programmatically. |
| **Prowler** | An open-source CSPM tool used to scan the AWS environment and detect the public bucket misconfiguration. |
| **AWS CloudTrail** | Used to review management events and understand the investigation limitations when data events are not enabled. |
| **AWS Account-Level Block Public Access** | The preventive guardrail that overrides bucket-level settings to block public access across the entire account. |

## Lab Environment

- **Cloud Provider:** AWS (Global partition)
- **Region:** `us-east-1`
- **Bucket Name:** `kennethkok-cloudsec-lab-2026`
- **Test Object:** `secret-data-txt.txt` (containing simulated sensitive text)

---
