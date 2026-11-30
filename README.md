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

## Step 1: Creating the Vulnerability

A new S3 bucket was created with the default security settings, which block all public access. To simulate a realistic misconfiguration, the bucket-level Block Public Access settings were disabled, and the test object was made publicly readable.

**1.1 Creating a bucket:**
Bucket is private by default and AWS automatically enables all four public access settings on new buckets
```
aws s3api create-bucket --bucket kennethkok-cloudsec-lab-2026 --region us-east-1
```

**1.2 Uploading a simulated sensitive file:**
The file contains simulated sensitive text. It represents any file that should never be exposed - Customer data, configuration backups or internal documents. Uploading it while the bucket is still private confirms that the default state is secure
```
aws s3 cp secret-data-txt.txt s3://kennethkok-cloudsec-lab-2026/
```

**1.3 Disabling bucket level block public access settings:**
This step lowers the security. Each of the four settings control a different aspect of public access:
- `BlockPublicAcls`: Prevents new public ACLs from being applied
- `IgnorePublicAcls`:  Causes S3 to ignore any existing public ACLs
- `BlockPublicPolicy`: Prevents bucket policies that grant public access
- `RestrictPublicBuckets`: Restricts access to buckets with public policies to only AWS services and authorized users.
```
aws s3api put-public-access-block \
  --bucket kennethkok-cloudsec-lab-2026 \
  --public-access-block-configuration \
  "BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false"
```

**1.4 Applying a public read ACL to the object:**
This is the actual misconfiguration.The public-read ACL grants the AllUsers group permission to read the object. Because the bucket-level block was disabled in step 1.3, S3 accepts this ACL
```
aws s3api put-object-acl --bucket kennethkok-cloudsec-lab-2026 --key secret-data-txt.txt --acl public-read
```

**Evidence of exposure:** The object URL was accessed in a browser, confirming the file was publicly readable. 
```
aws s3 presign s3://kennethkok-cloudsec-lab-2026/secret-data-txt.txt
```
![Image of bucket exposure](img/image-02.png) ![Image of bucket exposure](img/image-01.png)

---

## Step 2: Detection  
**Objective:** <br>
The goal of this step is to use an industry-standard, open-source cloud security posture management (CSPM) tool to detect the misconfiguration created in Step 1. This demonstrates the principle of independent verification rather than relying on manual inspection. 

Prowler is chosen because it is widely used in real security assessment and maps its checks to compliance frameworks such as CPI-DSS, MITRE ATT&CK, AWS FTR and more. 

**2.1 Command and execution:**
The scan was scoped to only the relevant S3 check to keep the output focused and fast
```
uv run --python 3.12 --with prowler prowler aws --checks s3_bucket_public_access
```
- `--checks s3_bucket_public_access`: Runs only the specific check for public S3 access, rather than the full suite of hundreds of checks

**2.2 Evidence of detection:**
The report shows the bucket with a `FAIL` status under the `s3_bucket_public_access` check. The `STATUS_EXTENDED` column contains the specific reason

![Image of bucket exposure](img/image-03.png) ![Image of bucket exposure](img/image-04.png)

--- 

## Step 3: Investigation and limitations  
The vulnerability was live from the moment the object ACL was set to `public-read` until the bucket-level Block Public Access settings were re-enabled. But did anyone outside the environment download the object during that window?

The only authoritative soruce for this is CloudTrail data events, however management events record configuration changes and not object-level reads. 

**What can CloudTrail show and not show**
| Event type | What it records | 
| :--- | :--- |
| Management events | Resource changes: `CreateBucket`,`PutBucketAcl`,`PutPublicAccessBlock`,`PutObjectAcl` |
| Data events | Object-level operations: `GetObject`, `PutObject`, `DeleteObject` |

By default, AWS CloudTrail captures management events. This does not include read or write operations on individual objects in S3 buckets. Enabling data events incurs additional chages and must be configured before the events occur.

**How would this be handled in a professional setting?**

- Determine the exposure window

  Using the management events timeline, establish the exact start and end times of the misconfiguration. This defines the window for which access logs would need to be reviewed

- Enable data events (if not already enabled)
  
  For future protection, enable S3 data events on CloudTrail for the affected bucket. From that point forward, every `GetObject` call is logged with the caller's identity, source IP and timestamp

- Query existing logs

  If data events had been enabled, the investigation would query the trail's destination for `GetObject` events on the specific object during the exposure window.

- Assess the impact

  If access is confirmed, determine:
  - How many times the object was accessed?
  - From which IP address or geographic locations?
  - Was the access pattern consistent with automated scanning or targeted retrieval?

- Document the gap

  The absence of data event is a finding. The investigation report would state 'Object-level access could not be determined due to the absence of Cloudtrail data event logging. This control gap should be remediated to enable future investigations.'