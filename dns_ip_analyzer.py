#!/usr/bin/env python3
"""
DNS/IP Analyzer Script

This script performs comprehensive network analysis including:
- DNS to IP resolution and vice versa
- Ping connectivity testing
- Port scanning for common services
- SSL certificate information retrieval
- Excel report generation

Author: AI Assistant
Requires: Python 3.6+ with required packages (see requirements.txt)
"""

import socket
import ssl
import subprocess
import threading
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import ipaddress
import re

try:
    import pandas as pd
    import openpyxl
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils.dataframe import dataframe_to_rows
except ImportError as e:
    print(f"Missing required package: {e}")
    print("Please install required packages: pip install pandas openpyxl")
    exit(1)

class DNSIPAnalyzer:
    def __init__(self, input_file="input.txt", output_file="network_analysis.xlsx"):
        self.input_file = input_file
        self.output_file = output_file
        self.results = []
        self.common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 3389, 5432, 3306, 8080, 8443]
        self.ssl_ports = [443, 8443, 993, 995]  # Common SSL/TLS ports
        
    def is_valid_ip(self, address):
        """Check if the given string is a valid IP address"""
        try:
            ipaddress.ip_address(address)
            return True
        except ValueError:
            return False
    
    def extract_hostname_from_url(self, input_str):
        """Extract hostname from URL or return the input if it's already a hostname/IP"""
        # Remove common URL prefixes
        cleaned = input_str.strip()
        if cleaned.startswith(('http://', 'https://')):
            # Extract hostname from URL
            from urllib.parse import urlparse
            try:
                parsed = urlparse(cleaned)
                return parsed.hostname or parsed.netloc
            except:
                # Fallback: simple string manipulation
                cleaned = cleaned.replace('http://', '').replace('https://', '')
                return cleaned.split('/')[0].split(':')[0]
        return cleaned
    
    def is_valid_domain(self, domain):
        """Check if the given string is a valid domain name"""
        pattern = re.compile(
            r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+'  # Domain parts
            r'[a-zA-Z]{2,}$'  # TLD
        )
        return bool(pattern.match(domain))
    
    def resolve_dns_to_ip(self, hostname):
        """Resolve DNS hostname to IP address"""
        try:
            ip_address = socket.gethostbyname(hostname)
            return ip_address, "Success"
        except socket.gaierror as e:
            return None, f"DNS Resolution Failed: {str(e)}"
    
    def resolve_ip_to_dns(self, ip_address):
        """Resolve IP address to DNS hostname"""
        try:
            hostname = socket.gethostbyaddr(ip_address)[0]
            return hostname, "Success"
        except socket.herror as e:
            return None, f"Reverse DNS Failed: {str(e)}"
    
    def ping_host(self, target, timeout=3):
        """Ping a host to check connectivity"""
        try:
            # Use ping command based on OS
            import platform
            if platform.system().lower() == 'windows':
                # Windows ping: ping -n 1 -w timeout_ms target
                command = ['ping', '-n', '1', '-w', str(timeout * 1000), target]
            else:
                # Linux/Mac ping: ping -c 1 -W timeout_sec target
                command = ['ping', '-c', '1', '-W', str(timeout), target]
            
            result = subprocess.run(command, capture_output=True, text=True, timeout=timeout + 2)
            
            if result.returncode == 0:
                # Extract ping time if available
                output = result.stdout.lower()
                if 'time=' in output:
                    time_match = re.search(r'time[<=]([0-9.]+)ms', output)
                    if time_match:
                        return True, f"Success ({time_match.group(1)}ms)"
                return True, "Success"
            else:
                # Check if it's a DNS resolution issue
                if 'could not find host' in result.stdout.lower() or 'ping request could not find host' in result.stdout.lower():
                    return False, "DNS resolution failed"
                return False, "Host unreachable"
        except subprocess.TimeoutExpired:
            return False, "Ping timeout"
        except Exception as e:
            return False, f"Ping error: {str(e)}"
    
    def scan_port(self, host, port, timeout=2):
        """Check if a specific port is open"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            return result == 0
        except Exception:
            return False
    
    def scan_ports(self, host, ports=None, timeout=2):
        """Scan multiple ports on a host"""
        if ports is None:
            ports = self.common_ports
        
        open_ports = []
        
        def check_port(port):
            if self.scan_port(host, port, timeout):
                return port
            return None
        
        with ThreadPoolExecutor(max_workers=20) as executor:
            future_to_port = {executor.submit(check_port, port): port for port in ports}
            for future in as_completed(future_to_port):
                result = future.result()
                if result:
                    open_ports.append(result)
        
        return sorted(open_ports)
    
    def get_ssl_certificate_info(self, hostname, port=443, timeout=10):
        """Get SSL certificate information with improved error handling"""
        try:
            # Create SSL context that requests certificate information
            context = ssl.create_default_context()
            # We need to verify the certificate to get its details
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
            # Allow older ciphers if needed
            try:
                context.set_ciphers('DEFAULT:@SECLEVEL=1')
            except ssl.SSLError:
                pass  # Ignore if cipher setting fails
            
            # Try to establish connection
            with socket.create_connection((hostname, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    # Get certificate in dictionary format
                    cert = ssock.getpeercert()
                    
                    if cert is not None and cert:
                        # Extract certificate information with better error handling
                        try:
                            subject = dict(x[0] for x in cert.get('subject', [])) if cert.get('subject') else {}
                            issuer = dict(x[0] for x in cert.get('issuer', [])) if cert.get('issuer') else {}
                            
                            # Handle date parsing more robustly
                            try:
                                not_before = datetime.strptime(cert.get('notBefore'), '%b %d %H:%M:%S %Y %Z')
                                not_after = datetime.strptime(cert.get('notAfter'), '%b %d %H:%M:%S %Y %Z')
                                days_until_expiry = (not_after - datetime.now()).days
                            except (ValueError, TypeError) as date_error:
                                print(f"Date parsing error for {hostname}: {date_error}")
                                print(f"notBefore: {cert.get('notBefore')}, notAfter: {cert.get('notAfter')}")
                                not_before = None
                                not_after = None
                                days_until_expiry = 0
                            
                            cert_info = {
                                'subject_cn': subject.get('commonName', 'N/A'),
                                'issuer_cn': issuer.get('commonName', 'N/A'),
                                'issuer_org': issuer.get('organizationName', 'N/A'),
                                'not_before': not_before.strftime('%Y-%m-%d') if not_before else 'N/A',
                                'not_after': not_after.strftime('%Y-%m-%d') if not_after else 'N/A',
                                'days_until_expiry': days_until_expiry,
                                'serial_number': cert.get('serialNumber', 'N/A'),
                                'version': cert.get('version', 'N/A')
                            }
                            
                            return cert_info, "Success"
                            
                        except Exception as cert_parse_error:
                            return None, f"Certificate parsing error: {str(cert_parse_error)}"
                    else:
                        return None, "No certificate found"
        
        except socket.timeout:
            return None, "Connection timeout"
        except ConnectionRefusedError:
            return None, "Connection refused"
        except ssl.SSLError as e:
            ssl_error = str(e).lower()
            if "certificate verify failed" in ssl_error:
                return None, "Certificate verification failed"
            elif "handshake failure" in ssl_error:
                return None, "SSL handshake failure"
            elif "protocol version" in ssl_error:
                return None, "SSL protocol version mismatch"
            else:
                return None, f"SSL error: {str(e)}"
        except socket.gaierror:
            return None, "DNS resolution failed"
        except Exception as e:
            return None, f"Certificate error: {str(e)}"
    
    def analyze_target(self, target):
        """Perform comprehensive analysis on a single target"""
        print(f"Analyzing: {target}")
        
        result = {
            'input': target,
            'dns_name': '',
            'ip_address': '',
            'ping_status': '',
            'open_ports': '',
            'ssl_subject': '',
            'ssl_issuer': '',
            'ssl_expiry': '',
            'ssl_days_left': '',
            'analysis_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'notes': ''
        }
        
        # Extract hostname from URL if needed
        cleaned_target = self.extract_hostname_from_url(target)
        if cleaned_target != target:
            result['notes'] += f"Extracted hostname from URL; "
        
        # Determine if input is IP or DNS
        if self.is_valid_ip(cleaned_target):
            # Input is IP address
            result['ip_address'] = cleaned_target
            dns_name, dns_status = self.resolve_ip_to_dns(cleaned_target)
            if dns_name:
                result['dns_name'] = dns_name
            else:
                result['notes'] += f"Reverse DNS: {dns_status}; "
        
        elif self.is_valid_domain(cleaned_target):
            # Input is domain name
            result['dns_name'] = cleaned_target
            ip_address, ip_status = self.resolve_dns_to_ip(cleaned_target)
            if ip_address:
                result['ip_address'] = ip_address
            else:
                result['notes'] += f"DNS Resolution: {ip_status}; "
                return result  # Can't continue without IP
        
        else:
            result['notes'] = "Invalid input format (not a valid IP or domain)"
            return result
        
        # Ping test
        if result['ip_address']:
            ping_success, ping_msg = self.ping_host(result['ip_address'])
            result['ping_status'] = ping_msg
            
            if ping_success:
                # Port scanning
                open_ports = self.scan_ports(result['ip_address'])
                result['open_ports'] = ', '.join(map(str, open_ports)) if open_ports else 'None detected'
                
                # SSL certificate check - try multiple approaches and ports
                hostname = result['dns_name'] if result['dns_name'] else result['ip_address']
                ssl_found = False
                
                # First, check SSL on any open SSL ports
                ssl_open_ports = [port for port in open_ports if port in self.ssl_ports]
                for ssl_port in ssl_open_ports:
                    cert_info, cert_status = self.get_ssl_certificate_info(hostname, ssl_port)
                    
                    if cert_info:
                        result['ssl_subject'] = cert_info['subject_cn']
                        result['ssl_issuer'] = f"{cert_info['issuer_cn']} ({cert_info['issuer_org']})"
                        result['ssl_expiry'] = cert_info['not_after']
                        result['ssl_days_left'] = str(cert_info['days_until_expiry'])
                        
                        if cert_info['days_until_expiry'] < 30:
                            result['notes'] += "SSL cert expires soon; "
                        if ssl_port != 443:
                            result['notes'] += f"SSL on port {ssl_port}; "
                        ssl_found = True
                        break
                    else:
                        result['notes'] += f"SSL check ({ssl_port}): {cert_status}; "
                
                # If no SSL info yet and we have a domain name, try port 443 even if not detected as open
                # (sometimes port scanning fails but SSL connection works)
                if not ssl_found and result['dns_name']:
                    cert_info, cert_status = self.get_ssl_certificate_info(hostname, 443)
                    
                    if cert_info:
                        result['ssl_subject'] = cert_info['subject_cn']
                        result['ssl_issuer'] = f"{cert_info['issuer_cn']} ({cert_info['issuer_org']})"
                        result['ssl_expiry'] = cert_info['not_after']
                        result['ssl_days_left'] = str(cert_info['days_until_expiry'])
                        
                        if cert_info['days_until_expiry'] < 30:
                            result['notes'] += "SSL cert expires soon; "
                        result['notes'] += "SSL found (port scan missed); "
                        ssl_found = True
                    else:
                        # Only add error note if it's not a connection refused (which is expected for non-HTTPS sites)
                        if "connection refused" not in cert_status.lower() and "connection timeout" not in cert_status.lower():
                            result['notes'] += f"SSL check: {cert_status}; "
            else:
                result['open_ports'] = 'Host unreachable'
        
        return result
    
    def read_input_file(self):
        """Read targets from input file"""
        targets = []
        try:
            with open(self.input_file, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):  # Skip empty lines and comments
                        targets.append(line)
            print(f"Loaded {len(targets)} targets from {self.input_file}")
        except FileNotFoundError:
            print(f"Input file '{self.input_file}' not found. Creating sample file...")
            self.create_sample_input_file()
            print(f"Please edit '{self.input_file}' with your targets and run again.")
            return []
        except Exception as e:
            print(f"Error reading input file: {e}")
            return []
        
        return targets
    
    def create_sample_input_file(self):
        """Create a sample input file"""
        sample_content = """# DNS/IP Analysis Input File
# Add one IP address or domain name per line
# Lines starting with # are ignored

# Example entries:
google.com
8.8.8.8
microsoft.com
1.1.1.1
github.com
192.168.1.1
"""
        try:
            with open(self.input_file, 'w', encoding='utf-8') as f:
                f.write(sample_content)
        except Exception as e:
            print(f"Error creating sample input file: {e}")
    
    def create_excel_report(self):
        """Create Excel report with analysis results"""
        if not self.results:
            print("No results to export")
            return
        
        # Create DataFrame
        df = pd.DataFrame(self.results)
        
        # Reorder columns
        column_order = [
            'input', 'dns_name', 'ip_address', 'ping_status', 'open_ports',
            'ssl_subject', 'ssl_issuer', 'ssl_expiry', 'ssl_days_left',
            'analysis_time', 'notes'
        ]
        df = df[column_order]
        
        # Rename columns for better readability
        df.columns = [
            'Input', 'DNS Name', 'IP Address', 'Ping Status', 'Open Ports',
            'SSL Subject', 'SSL Issuer', 'SSL Expiry Date', 'SSL Days Left',
            'Analysis Time', 'Notes'
        ]
        
        # Create Excel file with formatting
        with pd.ExcelWriter(self.output_file, engine='openpyxl') as writer:
            df.to_excel(writer, sheet_name='Network Analysis', index=False)
            
            # Get the workbook and worksheet
            workbook = writer.book
            worksheet = writer.sheets['Network Analysis']
            
            # Define styles
            header_font = Font(bold=True, color='FFFFFF')
            header_fill = PatternFill(start_color='366092', end_color='366092', fill_type='solid')
            
            # Format headers
            for cell in worksheet[1]:
                cell.font = header_font
                cell.fill = header_fill
                cell.alignment = Alignment(horizontal='center')
            
            # Auto-adjust column widths
            for column in worksheet.columns:
                max_length = 0
                column_letter = column[0].column_letter
                
                for cell in column:
                    try:
                        if len(str(cell.value)) > max_length:
                            max_length = len(str(cell.value))
                    except:
                        pass
                
                adjusted_width = min(max_length + 2, 50)  # Cap at 50 characters
                worksheet.column_dimensions[column_letter].width = adjusted_width
            
            # Add conditional formatting for SSL expiry
            from openpyxl.formatting.rule import CellIsRule
            
            # Highlight SSL certificates expiring soon (less than 30 days)
            red_fill = PatternFill(start_color='FFCCCC', end_color='FFCCCC', fill_type='solid')
            yellow_fill = PatternFill(start_color='FFFFCC', end_color='FFFFCC', fill_type='solid')
            
            ssl_days_col = 'I'  # SSL Days Left column
            worksheet.conditional_formatting.add(
                f'{ssl_days_col}2:{ssl_days_col}{len(df) + 1}',
                CellIsRule(operator='lessThan', formula=['30'], fill=red_fill)
            )
            worksheet.conditional_formatting.add(
                f'{ssl_days_col}2:{ssl_days_col}{len(df) + 1}',
                CellIsRule(operator='between', formula=['30', '90'], fill=yellow_fill)
            )
        
        print(f"Excel report created: {self.output_file}")
    
    def run_analysis(self, max_workers=10):
        """Run the complete analysis"""
        print("=== DNS/IP Network Analyzer ===")
        print(f"Input file: {self.input_file}")
        print(f"Output file: {self.output_file}")
        print()
        
        # Read input targets
        targets = self.read_input_file()
        if not targets:
            return
        
        print(f"Starting analysis of {len(targets)} targets...")
        start_time = time.time()
        
        # Analyze targets with threading for better performance
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_target = {executor.submit(self.analyze_target, target): target for target in targets}
            
            for future in as_completed(future_to_target):
                target = future_to_target[future]
                try:
                    result = future.result()
                    self.results.append(result)
                except Exception as e:
                    print(f"Error analyzing {target}: {e}")
                    # Add error result
                    error_result = {
                        'input': target,
                        'dns_name': '',
                        'ip_address': '',
                        'ping_status': '',
                        'open_ports': '',
                        'ssl_subject': '',
                        'ssl_issuer': '',
                        'ssl_expiry': '',
                        'ssl_days_left': '',
                        'analysis_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                        'notes': f'Analysis error: {str(e)}'
                    }
                    self.results.append(error_result)
        
        end_time = time.time()
        print(f"\nAnalysis completed in {end_time - start_time:.2f} seconds")
        
        # Create Excel report
        self.create_excel_report()
        
        # Print summary
        print(f"\n=== Analysis Summary ===")
        print(f"Total targets analyzed: {len(self.results)}")
        
        successful_pings = sum(1 for r in self.results if 'Success' in r.get('ping_status', ''))
        print(f"Successful pings: {successful_pings}")
        
        ssl_certs_found = sum(1 for r in self.results if r.get('ssl_subject', ''))
        print(f"SSL certificates found: {ssl_certs_found}")
        
        expiring_soon = sum(1 for r in self.results 
                          if r.get('ssl_days_left', '').isdigit() and int(r['ssl_days_left']) < 30)
        if expiring_soon > 0:
            print(f"SSL certificates expiring soon (< 30 days): {expiring_soon}")
        
        print(f"\nDetailed results saved to: {self.output_file}")

def main():
    """Main function"""
    import argparse
    
    parser = argparse.ArgumentParser(description='DNS/IP Network Analyzer')
    parser.add_argument('-i', '--input', default='input.txt', help='Input file with targets')
    parser.add_argument('-o', '--output', default='network_analysis.xlsx', help='Output Excel file')
    parser.add_argument('-w', '--workers', type=int, default=10, help='Number of worker threads')
    
    args = parser.parse_args()
    
    analyzer = DNSIPAnalyzer(args.input, args.output)
    analyzer.run_analysis(args.workers)

if __name__ == '__main__':
    main()