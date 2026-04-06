import re
import requests
from urllib.parse import urlparse
import csv

API_KEY = "API"

def read_email(file_path):
    with open(file_path, "r") as file:
        return file.read()

def extract_urls(email_text):
    return re.findall(r'https?://[^\s]+', email_text)

def extract_domain(url):
    return urlparse(url).netloc


def check_virustotal(url):
    headers = {"x-apikey": "API"}
    
    response = requests.post(
        "https://www.virustotal.com/api/v3/urls",
        headers=headers,
        data={"url": url}
    )
    
    return response.json()


def save_to_csv(results):
    with open("report.csv", "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["URL", "Domain", "Status"])
        
        for row in results:
            writer.writerow(row)

def detect_suspicious(url):
    keywords = ["login", "bank", "verify", "account"]
    for word in keywords:
        if word in url:
            return " Suspicious"
    return "Safe/Unknown"


def main():
    print(" Phishing Analysis Started...\n")
    
    email_text = read_email("email.txt")
    urls = extract_urls(email_text)
    
    if not urls:
        print("No URLs found.")
        return
    
    results = []
    
    for url in urls:
        domain = extract_domain(url)
        
        print(f"Checking URL: {url}")
        
        try:
            vt_result = check_virustotal(url)
            status = detect_suspicious(url)
        except:
            status = "Error checking"
        
        print(f"Result: {status}\n")
        
        results.append([url, domain, status])
    
    save_to_csv(results)
    
    print(" Analysis Complete!")
    print(" Report saved as report.csv")

if __name__ == "__main__":
    main()


