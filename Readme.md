# Analyzing SMTP Log Files Using Splunk SIEM

## Introduction
SMTP (Simple Mail Transfer Protocol) log files contain valuable information about email communication, including sender and recipient addresses, timestamps, email subjects, and more. Analyzing SMTP logs using Splunk SIEM enables security professionals to monitor email traffic, detect anomalies, and identify potential security threats.

## Project Overview
In this project, we will upload sample SMTP log files to Splunk SIEM and perform various analyses to gain insights into email communication within the network.

## Prerequisites
Before starting the project, ensure the following:
- Splunk instance is installed and configured.
- SMTP log data sources are configured to forward logs to Splunk.

## Steps to Upload Sample SMTP Log Files to Splunk SIEM

### 1. Prepare Sample SMTP Log Files
- Obtain sample [SMTP log file](https://www.secrepo.com/maccdc2012/smtp.log.gz) in a suitable format (e.g., text files).
- Ensure the log files contain relevant SMTP events, including timestamps, sender and recipient addresses, email subjects, etc.
- Save the sample log files in a directory accessible by the Splunk instance.

### 2. Upload Log Files to Splunk
- Log in to the Splunk web interface.
- Navigate to **Settings** > **Add Data**.
- Select **Upload** as the data input method.

### 3. Choose File
- Click on **Select File** and choose the sample SMTP log file you prepared earlier.

### 4. Set Source Type
- In the **Set Source Type** section, specify the source type for the uploaded log file.
- Choose the appropriate source type for SMTP logs (e.g., `mail` or a custom source type if applicable).

### 5. Review Settings
- Review other settings such as index, host, and sourcetype.
- Ensure the settings are configured correctly to match the sample SMTP log file.

### 6. Click Upload
- Once all settings are configured, click on the **Review** button.
- Review the settings one final time to ensure accuracy.
- Click **Submit** to upload the sample SMTP log file to Splunk.

### 7. Verify Upload
- After uploading, navigate to the search bar in the Splunk interface.
- Run a search query to verify that the uploaded SMTP events are visible.

## Steps to Analyze SMTP Log Files in Splunk SIEM


### 1. Search for SMTP Events
- Open Splunk interface and navigate to the search bar.
- Enter the following search query to retrieve SMTP events
```
source="smtp.log" host="SoujanyaPC" sourcetype="smtp"
```

### 2. Extract Relevant Fields
- Identify key fields in SMTP logs such as timestamps, sender and recipient addresses, email subjects, etc.
- Use Splunk's field extraction capabilities or regular expressions to extract these fields for better analysis.
```
| rex field=_raw "<regex_pattern>"
source="smtp.log" host="SoujanyaPC" sourcetype="smtp"
| rex field=_raw "^(?<timestamp>\d+\.\d+)\s+(?<uid>\S+)\s+(?<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?<src_port>\d+)\s+(?<dst_ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?<dst_port>\d+)\s+(?<field7>\S+)\s+(?<domain>\S+)\s+(?<field9>\S+)\s+(?<field10>\S+)\s+(?<field11>\S+)\s+(?<field12>\S+)\s+(?<field13>\S+)\s+(?<field14>\S+)\s+(?<field15>\S+)\s+(?<field16>\S+)\s+(?<field17>\S+)\s+(?<field18>\S+)\s+(?<field19>\S+)\s+(?<field20>\S+)\s+(?<smtp_response>[^ ]+\s[^ ]+\s[^ ]+.*?)(?=\s+\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3},\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+(?<ip_pair>\d{1,3}(?:\.\d{1,3}){3},\d{1,3}(?:\.\d{1,3}){3})\s+(?<field23>\S+)\s+(?<field24>\S+)\s+(?<flags>\S+)"
| eval readable_time = strftime(timestamp, "%Y-%m-%d %H:%M:%S")
| table readable_time, uid, src_ip, src_port, dst_ip, dst_port, domain, smtp_response, ip_pair, flags

```
[SMTP_FieldExtraction](SMTP_FieldExtraction.png)
### 3. Analyze Email Traffic Patterns
- Determine the distribution of email senders:
```
source="smtp.log" host="SoujanyaPC" sourcetype="smtp"
| rex field=_raw "^(?<timestamp>\d+\.\d+)\s+(?<uid>\S+)\s+(?<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?<src_port>\d+)\s+(?<dst_ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?<dst_port>\d+)\s+(?<field7>\S+)\s+(?<domain>\S+)\s+(?<field9>\S+)\s+(?<field10>\S+)\s+(?<field11>\S+)\s+(?<field12>\S+)\s+(?<field13>\S+)\s+(?<field14>\S+)\s+(?<field15>\S+)\s+(?<field16>\S+)\s+(?<field17>\S+)\s+(?<field18>\S+)\s+(?<field19>\S+)\s+(?<field20>\S+)\s+(?<smtp_response>[^ ]+\s[^ ]+\s[^ ]+.*?)(?=\s+\d{1,3}(?:\.\d{1,3}){3},\d{1,3}(?:\.\d{1,3}){3})\s+(?<ip_pair>\d{1,3}(?:\.\d{1,3}){3},\d{1,3}(?:\.\d{1,3}){3})\s+(?<field23>\S+)\s+(?<field24>\S+)\s+(?<flags>\S+)"
| stats count by src_ip
| sort - count
```
[SMTP_Distribution_By_Sender](SMTP_Distribution_By_Sender.png)
- Identify top recipient addresses:
```
source="smtp.log" host="SoujanyaPC" sourcetype="smtp"
| rex field=_raw "^(?<timestamp>\d+\.\d+)\s+(?<uid>\S+)\s+(?<src_ip>\d+\.\d+\.\d+\.\d+)\s+(?<src_port>\d+)\s+(?<dst_ip>\d+\.\d+\.\d+\.\d+)\s+(?<dst_port>\d+)\s+(?<conn_state>\S+)\s+(?<domain>\S+)"
| stats count by domain
| sort - count
```
[SMTP_Top_Recipients](SMTP_Top_Recipients.png)
### 4. Detect Anomalies
- Look for unusual patterns in email traffic:
```
source="smtp.log" host="SoujanyaPC" sourcetype="smtp"
| rex field=_raw "^(?<timestamp>\d+\.\d+)\s+(?<uid>\S+)\s+(?<src_ip>\d+\.\d+\.\d+\.\d+)\s+(?<src_port>\d+)\s+(?<dst_ip>\d+\.\d+\.\d+\.\d+)\s+(?<dst_port>\d+)\s+(?<conn_state>\S+)\s+(?<domain>\S+)"
| timechart span=1h count by domain limit=50
```
[SMTP_Unusualpatterns](SMTP_Unusualpatterns.png)
### 5. Monitor User Behavior
- Monitor user behavior related to email communication:
```
index=<your_smtp_index> sourcetype=<your_smtp_sourcetype>
| stats count by user
```
- Identify users with multiple failed login attempts or unauthorized access attempts to email accounts:
```
index=<your_smtp_index> sourcetype=<your_smtp_sourcetype>
| search action="login" status="failed"
| stats count by user
```
- Analyze email activity patterns and deviations from normal behavior:
```
index=<your_smtp_index> sourcetype=<your_smtp_sourcetype>
| timechart span=1d count by user
```



## Conclusion
Analyzing SMTP log files with Splunk SIEM enhances network security by monitoring email traffic, detecting anomalies, and correlating data for threat detection. By leveraging Splunk's capabilities, organizations can proactively identify and respond to email-based threats, ensuring the integrity and confidentiality of their communications.

Feel free to customize these steps according to your specific use case and requirements. 
