#!/usr/bin/env python3
"""
Automated Reconnaissance Tool for Security Research

DISCLAIMER: This tool is for authorized security testing only.
The author is not responsible for any misuse or illegal activities.
Always obtain proper authorization before scanning any target.
"""

import argparse
import asyncio
import json
import os
import re
import sys
import time
import subprocess
import concurrent.futures
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Set, Optional, Tuple

import requests
from bs4 import BeautifulSoup
import dns.resolver
import yaml
from rich.console import Console
from rich.progress import Progress, track
from rich.table import Table
from rich.panel import Panel
from rich import print as rprint

console = Console()

class ReconTool:
    def __init__(self, config_file: str = "config.yaml"):
        self.config = self.load_config(config_file)
        self.target_domain = ""
        self.output_dir = ""
        self.subdomains = set()
        self.live_subdomains = set()
        self.vulnerabilities = []
        self.osint_data = {}
        
    def load_config(self, config_file: str) -> Dict:
        """Load configuration from YAML file"""
        default_config = {
            "api_keys": {
                "virustotal": "",
                "shodan": "",
                "censys_id": "",
                "censys_secret": "",
                "github_token": ""
            },
            "tools": {
                "subfinder": True,
                "amass": True,
                "assetfinder": True,
                "waybackurls": True,
                "gau": True,
                "nmap": True,
                "nuclei": True,
                "dirsearch": True,
                "gospider": True,
                "metagoofil": True,
                "theHarvester": True
            },
            "settings": {
                "threads": 50,
                "timeout": 10,
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
                "max_subdomains": 10000,
                "verify_ssl": True
            },
            "nuclei_templates": [
                "cves/",
                "vulnerabilities/",
                "exposures/",
                "misconfiguration/",
                "technologies/",
                "takeovers/"
            ]
        }
        
        if os.path.exists(config_file):
            with open(config_file, 'r') as f:
                try:
                    user_config = yaml.safe_load(f)
                    # Merge with default config
                    for key in default_config:
                        if key in user_config:
                            if isinstance(default_config[key], dict):
                                default_config[key].update(user_config[key])
                            else:
                                default_config[key] = user_config[key]
                except yaml.YAMLError as e:
                    console.print(f"[red]Error parsing config file: {e}[/red]")
                    console.print("[yellow]Using default configuration[/yellow]")
        else:
            # Create default config file
            with open(config_file, 'w') as f:
                yaml.dump(default_config, f, default_flow_style=False)
            console.print(f"[green]Created default config file at {config_file}[/green]")
            
        return default_config
    
    def setup_output_directory(self, domain: str) -> str:
        """Create output directory structure"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_dir = f"recon_results/{domain}_{timestamp}"
        
        os.makedirs(output_dir, exist_ok=True)
        os.makedirs(f"{output_dir}/subdomains", exist_ok=True)
        os.makedirs(f"{output_dir}/vulnerabilities", exist_ok=True)
        os.makedirs(f"{output_dir}/osint", exist_ok=True)
        os.makedirs(f"{output_dir}/screenshots", exist_ok=True)
        
        return output_dir
    
    def run_command(self, command: str, output_file: Optional[str] = None) -> str:
        """Run a shell command and return output"""
        try:
            if output_file:
                with open(output_file, 'w') as f:
                    process = subprocess.Popen(
                        command,
                        shell=True,
                        stdout=f,
                        stderr=subprocess.PIPE,
                        text=True
                    )
                _, stderr = process.communicate()
                if process.returncode != 0:
                    console.print(f"[red]Error running command: {command}[/red]")
                    console.print(f"[red]Error: {stderr}[/red]")
                return ""
            else:
                result = subprocess.run(
                    command,
                    shell=True,
                    capture_output=True,
                    text=True,
                    timeout=self.config["settings"]["timeout"]
                )
                if result.returncode != 0:
                    console.print(f"[red]Error running command: {command}[/red]")
                    console.print(f"[red]Error: {result.stderr}[/red]")
                    return ""
                return result.stdout
        except subprocess.TimeoutExpired:
            console.print(f"[red]Command timed out: {command}[/red]")
            return ""
        except Exception as e:
            console.print(f"[red]Error running command: {command}[/red]")
            console.print(f"[red]Exception: {str(e)}[/red]")
            return ""
    
    def discover_subdomains_passive(self, domain: str) -> Set[str]:
        """Discover subdomains using passive techniques"""
        console.print("[bold blue]Starting passive subdomain discovery...[/bold blue]")
        subdomains = set()
        
        # Subfinder
        if self.config["tools"]["subfinder"]:
            console.print("[green]Running subfinder...[/green]")
            output_file = f"{self.output_dir}/subdomains/subfinder.txt"
            self.run_command(f"subfinder -d {domain} -o {output_file}")
            if os.path.exists(output_file):
                with open(output_file, 'r') as f:
                    subdomains.update(line.strip() for line in f if line.strip())
        
        # Amass
        if self.config["tools"]["amass"]:
            console.print("[green]Running amass...[/green]")
            output_file = f"{self.output_dir}/subdomains/amass.txt"
            self.run_command(f"amass enum -passive -d {domain} -o {output_file}")
            if os.path.exists(output_file):
                with open(output_file, 'r') as f:
                    subdomains.update(line.strip() for line in f if line.strip())
        
        # Assetfinder
        if self.config["tools"]["assetfinder"]:
            console.print("[green]Running assetfinder...[/green]")
            output = self.run_command(f"assetfinder --subs-only {domain}")
            subdomains.update(line.strip() for line in output.split('\n') if line.strip())
        
        # VirusTotal API
        if self.config["api_keys"]["virustotal"]:
            console.print("[green]Querying VirusTotal API...[/green]")
            try:
                api_key = self.config["api_keys"]["virustotal"]
                url = f"https://www.virustotal.com/vtapi/v2/domain/report?apikey={api_key}&domain={domain}"
                response = requests.get(url, timeout=self.config["settings"]["timeout"])
                if response.status_code == 200:
                    data = response.json()
                    if "subdomains" in data:
                        subdomains.update(data["subdomains"])
            except Exception as e:
                console.print(f"[red]Error with VirusTotal API: {str(e)}[/red]")
        
        # Save combined results
        with open(f"{self.output_dir}/subdomains/all_subdomains.txt", 'w') as f:
            for subdomain in sorted(subdomains):
                f.write(f"{subdomain}\n")
        
        console.print(f"[green]Found {len(subdomains)} subdomains through passive methods[/green]")
        return subdomains
    
    def discover_subdomains_active(self, domain: str) -> Set[str]:
        """Discover subdomains using active techniques"""
        console.print("[bold blue]Starting active subdomain discovery...[/bold]")
        subdomains = set()
        
        # Amass active
        if self.config["tools"]["amass"]:
            console.print("[green]Running amass active enumeration...[/green]")
            output_file = f"{self.output_dir}/subdomains/amass_active.txt"
            self.run_command(f"amass enum -active -d {domain} -o {output_file}")
            if os.path.exists(output_file):
                with open(output_file, 'r') as f:
                    subdomains.update(line.strip() for line in f if line.strip())
        
        # DNS Bruteforce using a common wordlist
        console.print("[green]Running DNS bruteforce...[/green]")
        wordlist_path = "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt"
        if not os.path.exists(wordlist_path):
            wordlist_path = "wordlists/subdomains.txt"
            if not os.path.exists(wordlist_path):
                console.print("[yellow]No wordlist found for DNS bruteforce, skipping...[/yellow]")
                return subdomains
        
        with open(wordlist_path, 'r') as f:
            subdomain_list = [line.strip() for line in f]
        
        def check_subdomain(subdomain):
            try:
                full_domain = f"{subdomain}.{domain}"
                dns.resolver.resolve(full_domain, 'A')
                return full_domain
            except:
                return None
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.config["settings"]["threads"]) as executor:
            results = list(executor.map(check_subdomain, subdomain_list))
            subdomains.update(filter(None, results))
        
        # Save results
        with open(f"{self.output_dir}/subdomains/active_subdomains.txt", 'w') as f:
            for subdomain in sorted(subdomains):
                f.write(f"{subdomain}\n")
        
        console.print(f"[green]Found {len(subdomains)} subdomains through active methods[/green]")
        return subdomains
    
    def probe_subdomains(self, subdomains: Set[str]) -> Set[str]:
        """Check which subdomains are live"""
        console.print("[bold blue]Probing subdomains to check if they're live...[/bold]")
        live_subdomains = set()
        
        def check_subdomain_alive(subdomain):
            try:
                url = f"http://{subdomain}"
                response = requests.head(
                    url,
                    timeout=self.config["settings"]["timeout"],
                    headers={"User-Agent": self.config["settings"]["user_agent"]},
                    allow_redirects=True,
                    verify=self.config["settings"]["verify_ssl"]
                )
                if response.status_code < 500:
                    return subdomain, response.status_code
            except:
                try:
                    url = f"https://{subdomain}"
                    response = requests.head(
                        url,
                        timeout=self.config["settings"]["timeout"],
                        headers={"User-Agent": self.config["settings"]["user_agent"]},
                        allow_redirects=True,
                        verify=self.config["settings"]["verify_ssl"]
                    )
                    if response.status_code < 500:
                        return subdomain, response.status_code
                except:
                    pass
            return None
        
        with Progress() as progress:
            task = progress.add_task("[green]Probing subdomains...", total=len(subdomains))
            
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.config["settings"]["threads"]) as executor:
                futures = [executor.submit(check_subdomain_alive, subdomain) for subdomain in subdomains]
                
                for future in concurrent.futures.as_completed(futures):
                    result = future.result()
                    if result:
                        subdomain, status_code = result
                        live_subdomains.add(subdomain)
                        progress.console.print(f"[green]Live: {subdomain} (Status: {status_code})[/green]")
                    progress.advance(task)
        
        # Save live subdomains
        with open(f"{self.output_dir}/subdomains/live_subdomains.txt", 'w') as f:
            for subdomain in sorted(live_subdomains):
                f.write(f"{subdomain}\n")
        
        console.print(f"[green]Found {len(live_subdomains)} live subdomains[/green]")
        return live_subdomains
    
    def scan_ports(self, subdomains: Set[str]) -> Dict[str, List[int]]:
        """Scan for open ports on live subdomains"""
        console.print("[bold blue]Scanning for open ports on live subdomains...[/bold]")
        port_results = {}
        
        if not self.config["tools"]["nmap"]:
            console.print("[yellow]Nmap disabled in config, skipping port scan[/yellow]")
            return port_results
        
        for subdomain in track(list(subdomains)[:50], description="Scanning ports..."):
            console.print(f"[green]Scanning ports on {subdomain}...[/green]")
            output_file = f"{self.output_dir}/subdomains/ports_{subdomain.replace('.', '_')}.xml"
            self.run_command(
                f"nmap -sS -T4 -p 21,22,23,25,53,80,110,135,139,143,443,445,993,995,1723,3306,3389,5432,5900,8080,8443 -oX {output_file} {subdomain}",
                output_file=None
            )
            
            # Parse XML results
            try:
                import xml.etree.ElementTree as ET
                tree = ET.parse(output_file)
                root = tree.getroot()
                
                open_ports = []
                for port in root.findall('.//port'):
                    state = port.find('state')
                    if state is not None and state.attrib['state'] == 'open':
                        port_id = port.attrib['portid']
                        open_ports.append(int(port_id))
                
                if open_ports:
                    port_results[subdomain] = open_ports
                    console.print(f"[green]Open ports on {subdomain}: {', '.join(map(str, open_ports))}[/green]")
            except Exception as e:
                console.print(f"[red]Error parsing nmap results for {subdomain}: {str(e)}[/red]")
        
        # Save port results
        with open(f"{self.output_dir}/subdomains/port_scan_results.json", 'w') as f:
            json.dump(port_results, f, indent=4)
        
        return port_results
    
    def run_vulnerability_scans(self, subdomains: Set[str]) -> List[Dict]:
        """Run vulnerability scans on live subdomains"""
        console.print("[bold blue]Running vulnerability scans...[/bold]")
        vulnerabilities = []
        
        if not self.config["tools"]["nuclei"]:
            console.print("[yellow]Nuclei disabled in config, skipping vulnerability scan[/yellow]")
            return vulnerabilities
        
        # Prepare targets file
        targets_file = f"{self.output_dir}/subdomains/live_targets.txt"
        with open(targets_file, 'w') as f:
            for subdomain in subdomains:
                f.write(f"{subdomain}\n")
        
        # Run Nuclei with specified templates
        templates = " -t ".join(self.config["nuclei_templates"])
        output_file = f"{self.output_dir}/vulnerabilities/nuclei_results.json"
        
        console.print(f"[green]Running Nuclei with templates: {', '.join(self.config['nuclei_templates'])}[/green]")
        self.run_command(
            f"nuclei -l {targets_file} -t {templates} -json -o {output_file} -rate-limit 10 -c 50",
            output_file=None
        )
        
        # Parse Nuclei results
        if os.path.exists(output_file):
            with open(output_file, 'r') as f:
                for line in f:
                    try:
                        vuln = json.loads(line.strip())
                        vulnerabilities.append(vuln)
                    except json.JSONDecodeError:
                        continue
        
        # Run directory enumeration with dirsearch
        if self.config["tools"]["dirsearch"]:
            console.print("[green]Running directory enumeration with dirsearch...[/green]")
            for subdomain in list(subdomains)[:10]:  # Limit to first 10 to save time
                dir_output = f"{self.output_dir}/vulnerabilities/dirs_{subdomain.replace('.', '_')}.txt"
                self.run_command(
                    f"dirsearch -u http://{subdomain} -e php,asp,aspx,jsp,html,js -x 400,403,404,500,503 -t 20 -f -o {dir_output}",
                    output_file=None
                )
        
        console.print(f"[green]Found {len(vulnerabilities)} potential vulnerabilities[/green]")
        return vulnerabilities
    
    def run_osint_collection(self, domain: str) -> Dict:
        """Run OSINT collection to find leaked information"""
        console.print("[bold blue]Running OSINT collection...[/green]")
        osint_data = {
            "emails": set(),
            "urls": set(),
            "api_keys": set(),
            "files": set(),
            "metadata": {}
        }
        
        # Collect URLs from Wayback Machine
        if self.config["tools"]["waybackurls"]:
            console.print("[green]Collecting URLs from Wayback Machine...[/green]")
            output = self.run_command(f"waybackurls {domain}")
            urls = [line.strip() for line in output.split('\n') if line.strip()]
            osint_data["urls"].update(urls)
            
            # Save URLs
            with open(f"{self.output_dir}/osint/wayback_urls.txt", 'w') as f:
                for url in sorted(osint_data["urls"]):
                    f.write(f"{url}\n")
        
        # Collect URLs with gau
        if self.config["tools"]["gau"]:
            console.print("[green]Collecting URLs with gau...[/green]")
            output = self.run_command(f"gau {domain}")
            urls = [line.strip() for line in output.split('\n') if line.strip()]
            osint_data["urls"].update(urls)
        
        # Spider websites with gospider
        if self.config["tools"]["gospider"]:
            console.print("[green]Spidering websites with gospider...[/green]")
            output_file = f"{self.output_dir}/osint/spidered_urls.txt"
            self.run_command(
                f"gospider -s https://{domain} -o {self.output_dir}/osint/gospider -t 20 -d 2",
                output_file=None
            )
            
            # Extract URLs from gospider output
            if os.path.exists(f"{self.output_dir}/osint/gospider"):
                for file in os.listdir(f"{self.output_dir}/osint/gospider"):
                    if file.endswith(".json"):
                        with open(f"{self.output_dir}/osint/gospider/{file}", 'r') as f:
                            for line in f:
                                try:
                                    data = json.loads(line.strip())
                                    if "url" in data:
                                        osint_data["urls"].add(data["url"])
                                except json.JSONDecodeError:
                                    continue
        
        # Harvest emails with theHarvester
        if self.config["tools"]["theHarvester"]:
            console.print("[green]Harvesting emails with theHarvester...[/green]")
            output_file = f"{self.output_dir}/osint/harvester_results.html"
            self.run_command(
                f"theHarvester -d {domain} -b google,bing,linkedin,pgp -f {output_file}",
                output_file=None
            )
            
            # Parse emails from theHarvester output
            if os.path.exists(output_file):
                with open(output_file, 'r') as f:
                    content = f.read()
                    email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
                    emails = re.findall(email_pattern, content)
                    osint_data["emails"].update(emails)
        
        # Search for exposed API keys in public repositories
        if self.config["api_keys"]["github_token"]:
            console.print("[green]Searching for exposed API keys in GitHub...[/green]")
            try:
                token = self.config["api_keys"]["github_token"]
                headers = {"Authorization": f"token {token}"}
                
                # Common API key patterns
                api_patterns = [
                    r"AKIA[0-9A-Z]{16}",  # AWS
                    r"[a-zA-Z0-9_-]{32}",  # Generic 32-char key
                    r"AIza[0-9A-Za-z_-]{35}",  # Google
                    r"sk_live_[0-9a-zA-Z]{24}",  # Stripe
                    r"xoxb-[0-9]{12}-[0-9]{12}-[0-9a-zA-Z]{24}",  # Slack
                    r"ghp_[a-zA-Z0-9]{36}"  # GitHub
                ]
                
                # Search for files with potential API keys
                search_query = f"{domain}+in:file+filename:.env"
                url = f"https://api.github.com/search/code?q={search_query}"
                response = requests.get(url, headers=headers, timeout=self.config["settings"]["timeout"])
                
                if response.status_code == 200:
                    data = response.json()
                    if "items" in data:
                        for item in data["items"]:
                            file_url = item["url"]
                            file_response = requests.get(file_url, headers=headers, timeout=self.config["settings"]["timeout"])
                            if file_response.status_code == 200:
                                content = file_response.json().get("content", "")
                                if content:
                                    import base64
                                    decoded_content = base64.b64decode(content).decode('utf-8', errors='ignore')
                                    
                                    for pattern in api_patterns:
                                        matches = re.findall(pattern, decoded_content)
                                        if matches:
                                            osint_data["api_keys"].update(matches)
                                            console.print(f"[red]Potential API key found in {item['name']}[/red]")
            except Exception as e:
                console.print(f"[red]Error searching GitHub: {str(e)}[/red]")
        
        # Extract metadata from public documents
        if self.config["tools"]["metagoofil"]:
            console.print("[green]Extracting metadata from public documents...[/green]")
            self.run_command(
                f"metagoofil -d {domain} -t pdf,doc,xls,ppt,odp,ods,docx,xlsx,pptx -l 20 -n 5 -f {self.output_dir}/osint/metadata -o {self.output_dir}/osint/metadata_files",
                output_file=None
            )
        
        # Save OSINT results
        with open(f"{self.output_dir}/osint/emails.txt", 'w') as f:
            for email in sorted(osint_data["emails"]):
                f.write(f"{email}\n")
        
        with open(f"{self.output_dir}/osint/api_keys.txt", 'w') as f:
            for key in sorted(osint_data["api_keys"]):
                f.write(f"{key}\n")
        
        with open(f"{self.output_dir}/osint/combined_urls.txt", 'w') as f:
            for url in sorted(osint_data["urls"]):
                f.write(f"{url}\n")
        
        console.print(f"[green]OSINT collection complete[/green]")
        console.print(f"[green]Found {len(osint_data['emails'])} emails, {len(osint_data['urls'])} URLs, and {len(osint_data['api_keys'])} potential API keys[/green]")
        
        # Convert sets to lists for JSON serialization
        return {
            "emails": list(osint_data["emails"]),
            "urls": list(osint_data["urls"]),
            "api_keys": list(osint_data["api_keys"]),
            "files": list(osint_data["files"]),
            "metadata": osint_data["metadata"]
        }
    
    def generate_report(self) -> None:
        """Generate a comprehensive HTML report"""
        console.print("[bold blue]Generating report...[/bold blue]")
        
        # Create summary table
        table = Table(title="Reconnaissance Summary")
        table.add_column("Category", style="cyan")
        table.add_column("Count", style="magenta")
        
        table.add_row("Total Subdomains", str(len(self.subdomains)))
        table.add_row("Live Subdomains", str(len(self.live_subdomains)))
        table.add_row("Vulnerabilities Found", str(len(self.vulnerabilities)))
        table.add_row("Emails Found", str(len(self.osint_data.get("emails", []))))
        table.add_row("URLs Found", str(len(self.osint_data.get("urls", []))))
        table.add_row("Potential API Keys", str(len(self.osint_data.get("api_keys", []))))
        
        console.print(table)
        
        # Generate HTML report
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Reconnaissance Report for {self.target_domain}</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                h1 {{ color: #2c3e50; }}
                h2 {{ color: #3498db; }}
                table {{ border-collapse: collapse; width: 100%; margin-bottom: 20px; }}
                th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                th {{ background-color: #f2f2f2; }}
                tr:nth-child(even) {{ background-color: #f9f9f9; }}
                .vulnerability {{ margin-bottom: 15px; padding: 10px; border-left: 4px solid #e74c3c; background-color: #fadbd8; }}
                .info {{ margin-bottom: 15px; padding: 10px; border-left: 4px solid #3498db; background-color: #d6eaf8; }}
                .warning {{ margin-bottom: 15px; padding: 10px; border-left: 4px solid #f39c12; background-color: #fdebd0; }}
                .success {{ margin-bottom: 15px; padding: 10px; border-left: 4px solid #2ecc71; background-color: #d5f4e6; }}
            </style>
        </head>
        <body>
            <h1>Reconnaissance Report for {self.target_domain}</h1>
            <p>Generated on {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
            
            <h2>Summary</h2>
            <table>
                <tr><th>Category</th><th>Count</th></tr>
                <tr><td>Total Subdomains</td><td>{len(self.subdomains)}</td></tr>
                <tr><td>Live Subdomains</td><td>{len(self.live_subdomains)}</td></tr>
                <tr><td>Vulnerabilities Found</td><td>{len(self.vulnerabilities)}</td></tr>
                <tr><td>Emails Found</td><td>{len(self.osint_data.get("emails", []))}</td></tr>
                <tr><td>URLs Found</td><td>{len(self.osint_data.get("urls", []))}</td></tr>
                <tr><td>Potential API Keys</td><td>{len(self.osint_data.get("api_keys", []))}</td></tr>
            </table>
            
            <h2>Live Subdomains</h2>
            <table>
                <tr><th>Subdomain</th></tr>
        """
        
        for subdomain in sorted(self.live_subdomains):
            html_content += f"<tr><td>{subdomain}</td></tr>\n"
        
        html_content += """
            </table>
            
            <h2>Vulnerabilities</h2>
        """
        
        if self.vulnerabilities:
            for vuln in self.vulnerabilities:
                severity = vuln.get("info", {}).get("severity", "unknown")
                severity_class = {
                    "critical": "vulnerability",
                    "high": "vulnerability",
                    "medium": "warning",
                    "low": "info",
                    "info": "info"
                }.get(severity.lower(), "info")
                
                html_content += f"""
                <div class="{severity_class}">
                    <h3>{vuln.get("info", {}).get("name", "Unknown")}</h3>
                    <p><strong>Severity:</strong> {severity}</p>
                    <p><strong>Host:</strong> {vuln.get("host", "Unknown")}</p>
                    <p><strong>Description:</strong> {vuln.get("info", {}).get("description", "No description available")}</p>
                    <p><strong>Reference:</strong> {', '.join(vuln.get("info", {}).get("reference", []))}</p>
                </div>
                """
        else:
            html_content += "<p>No vulnerabilities were detected.</p>"
        
        html_content += """
            <h2>OSINT Data</h2>
            
            <h3>Emails</h3>
            <table>
                <tr><th>Email</th></tr>
        """
        
        for email in sorted(self.osint_data.get("emails", [])):
            html_content += f"<tr><td>{email}</td></tr>\n"
        
        html_content += """
            </table>
            
            <h3>Potential API Keys</h3>
            <table>
                <tr><th>Key</th></tr>
        """
        
        for key in sorted(self.osint_data.get("api_keys", [])):
            html_content += f"<tr><td>{key[:10]}...{key[-10:] if len(key) > 20 else ''}</td></tr>\n"
        
        html_content += """
            </table>
        </body>
        </html>
        """
        
        # Save HTML report
        report_file = f"{self.output_dir}/report.html"
        with open(report_file, 'w') as f:
            f.write(html_content)
        
        console.print(f"[green]Report saved to {report_file}[/green]")
    
    def run_recon(self, domain: str) -> None:
        """Run the full reconnaissance process"""
        self.target_domain = domain
        self.output_dir = self.setup_output_directory(domain)
        
        console.print(Panel.fit(f"[bold blue]Starting reconnaissance on {domain}[/bold blue]"))
        
        # 1. Discover subdomains
        passive_subdomains = self.discover_subdomains_passive(domain)
        active_subdomains = self.discover_subdomains_active(domain)
        self.subdomains = passive_subdomains.union(active_subdomains)
        
        # Limit the number of subdomains if needed
        if len(self.subdomains) > self.config["settings"]["max_subdomains"]:
            console.print(f"[yellow]Limiting subdomains to {self.config['settings']['max_subdomains']} (found {len(self.subdomains)})[/yellow]")
            self.subdomains = set(list(self.subdomains)[:self.config["settings"]["max_subdomains"]])
        
        # 2. Probe subdomains
        self.live_subdomains = self.probe_subdomains(self.subdomains)
        
        # 3. Port scanning
        self.scan_ports(self.live_subdomains)
        
        # 4. Vulnerability scanning
        self.vulnerabilities = self.run_vulnerability_scans(self.live_subdomains)
        
        # 5. OSINT collection
        self.osint_data = self.run_osint_collection(domain)
        
        # 6. Generate report
        self.generate_report()
        
        console.print(Panel.fit(f"[bold green]Reconnaissance complete! Results saved to {self.output_dir}[/bold green]"))

def main():
    parser = argparse.ArgumentParser(description="Automated Reconnaissance Tool for Security Research")
    parser.add_argument("domain", help="Target domain for reconnaissance")
    parser.add_argument("-c", "--config", default="config.yaml", help="Configuration file path")
    
    args = parser.parse_args()
    
    # Display disclaimer
    console.print(Panel.fit(
        "[bold red]DISCLAIMER: This tool is for authorized security testing only.[/bold red]\n"
        "[bold red]The author is not responsible for any misuse or illegal activities.[/bold red]\n"
        "[bold red]Always obtain proper authorization before scanning any target.[/bold red]",
        title="WARNING"
    ))
    
    # Initialize and run the tool
    recon = ReconTool(args.config)
    recon.run_recon(args.domain)

if __name__ == "__main__":
    main()
