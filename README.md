# DNS/IP Network Analyzer

A comprehensive network analysis tool that performs DNS resolution, IP connectivity testing, port scanning, and SSL certificate analysis. Results are automatically compiled into a detailed Excel report.

## Features

### 🔍 **DNS & IP Resolution**
- **Bidirectional Resolution**: Convert IP addresses to DNS names and vice versa
- **Input Flexibility**: Accepts both IP addresses and domain names
- **Error Handling**: Graceful handling of resolution failures with detailed error messages

### 🏓 **Connectivity Testing**
- **Ping Analysis**: Tests host reachability with response time measurement
- **Cross-Platform**: Works on Windows, Linux, and macOS
- **Timeout Control**: Configurable timeout settings for reliable testing

### 🔌 **Port Scanning**
- **Common Ports**: Scans standard service ports (21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 3389, 5432, 3306)
- **Multi-threaded**: Fast parallel scanning for efficient analysis
- **Service Detection**: Identifies open services and protocols

### 🔒 **SSL Certificate Analysis**
- **Certificate Details**: Extracts subject, issuer, and expiration information
- **Expiry Monitoring**: Calculates days until certificate expiration
- **Security Validation**: Identifies certificates expiring within 30 days
- **Comprehensive Data**: Includes serial numbers, versions, and validity periods

### 📊 **Excel Reporting**
- **Professional Format**: Clean, formatted Excel output with conditional formatting
- **Visual Indicators**: Color-coded cells for SSL certificate expiry warnings
- **Auto-sizing**: Automatically adjusts column widths for optimal readability
- **Detailed Columns**: DNS Name, IP Address, Ping Status, Open Ports, SSL Details, Analysis Time, Notes

## Installation

### Prerequisites
- **Python 3.6+** installed and accessible via PATH
- **PowerShell 5.1+** (for Windows wrapper script)

### Quick Setup

1. **Clone or download** the DNS-IP analyzer files
2. **Install dependencies** using the PowerShell wrapper:
   ```powershell
   .\Run-DNSIPAnalyzer.ps1 -InstallDependencies
   ```

3. **Or install manually**:
   ```bash
   pip install -r requirements.txt
   ```

### Required Python Packages
- `pandas` - Data manipulation and Excel export
- `openpyxl` - Excel file creation and formatting
- `ipaddress` - IP address validation and manipulation

## Usage

### PowerShell Wrapper (Recommended for Windows)

#### Create Sample Input File
```powershell
.\Run-DNSIPAnalyzer.ps1 -CreateSampleInput
```

#### Run Analysis
```powershell
# Basic analysis
.\Run-DNSIPAnalyzer.ps1

# Custom input/output files
.\Run-DNSIPAnalyzer.ps1 -InputFile "my_targets.txt" -OutputFile "results.xlsx"

# Adjust worker threads for performance
.\Run-DNSIPAnalyzer.ps1 -Workers 20
```

### Direct Python Execution

```bash
# Basic usage
python dns_ip_analyzer.py

# With custom parameters
python dns_ip_analyzer.py -i targets.txt -o analysis_results.xlsx -w 15
```

### Command Line Options

| Parameter | Description | Default |
|-----------|-------------|----------|
| `-i, --input` | Input file with targets | `input.txt` |
| `-o, --output` | Output Excel file | `network_analysis.xlsx` |
| `-w, --workers` | Number of worker threads | `10` |

## Input File Format

Create a text file with one IP address or domain name per line:

```text
# DNS/IP Analysis Input File
# Lines starting with # are ignored

# Popular websites
google.com
microsoft.com
github.com

# Public DNS servers
8.8.8.8
1.1.1.1
208.67.222.222

# Local network
192.168.1.1
192.168.1.254

# Corporate services
outlook.com
office365.com
```

## Output Excel Report

The generated Excel file contains the following columns:

| Column | Description |
|--------|-------------|
| **Input** | Original input (IP or domain) |
| **DNS Name** | Resolved domain name |
| **IP Address** | Resolved IP address |
| **Ping Status** | Connectivity test result with response time |
| **Open Ports** | List of detected open ports |
| **SSL Subject** | SSL certificate subject (Common Name) |
| **SSL Issuer** | Certificate authority information |
| **SSL Expiry Date** | Certificate expiration date |
| **SSL Days Left** | Days until certificate expires |
| **Analysis Time** | Timestamp of analysis |
| **Notes** | Additional information and error messages |

### Visual Indicators
- 🔴 **Red highlighting**: SSL certificates expiring within 30 days
- 🟡 **Yellow highlighting**: SSL certificates expiring within 90 days
- **Auto-sized columns**: Optimal width for content readability

## Performance Optimization

### Threading Configuration
- **Default**: 10 worker threads
- **Light load**: 5-8 threads for small target lists
- **Heavy load**: 15-25 threads for large-scale analysis
- **Network consideration**: Higher thread counts may trigger rate limiting

### Timeout Settings
- **Ping timeout**: 3 seconds
- **Port scan timeout**: 2 seconds per port
- **SSL timeout**: 5 seconds

## Troubleshooting

### Common Issues

#### Python Not Found
```
✗ Python not found in PATH
```
**Solution**: Install Python 3.6+ from [python.org](https://python.org) and ensure it's in your PATH

#### Missing Dependencies
```
✗ Missing packages: pandas, openpyxl
```
**Solution**: Run `pip install -r requirements.txt` or use `-InstallDependencies` flag

#### Permission Errors
```
Permission denied when creating Excel file
```
**Solution**: Ensure the output directory is writable and close any open Excel files

#### Network Timeouts
```
Ping timeout / SSL connection timeout
```
**Solution**: Check network connectivity and firewall settings

### Performance Tips

1. **Optimize thread count** based on your system and network capacity
2. **Use specific target lists** rather than broad IP ranges
3. **Run during off-peak hours** for better network performance
4. **Close other network-intensive applications** during analysis

## Security Considerations

- **Network scanning**: Be aware of your organization's security policies
- **Rate limiting**: Some services may block rapid connection attempts
- **Firewall logs**: Port scanning activities may be logged by security systems
- **SSL verification**: The tool disables SSL verification for certificate inspection

## Examples

### Basic Website Analysis
```text
# input.txt
google.com
microsoft.com
github.com
```

### Infrastructure Monitoring
```text
# infrastructure.txt
# Web servers
www.company.com
api.company.com

# Database servers
db1.internal.com
db2.internal.com

# Load balancers
lb1.company.com
lb2.company.com
```

### SSL Certificate Monitoring
```text
# ssl_monitoring.txt
https://secure.company.com
https://payment.company.com
https://api.company.com
```

## Advanced Features

### Custom Port Lists
Modify the `common_ports` list in the Python script to scan specific ports:
```python
self.common_ports = [80, 443, 8080, 8443, 9000]  # Custom ports
```

### Extended SSL Information
The tool captures comprehensive SSL certificate details:
- Subject Common Name
- Issuer information
- Validity period
- Serial number
- Certificate version

### Error Handling
- Graceful handling of network failures
- Detailed error messages in the Notes column
- Continuation of analysis despite individual target failures

## Contributing

Feel free to enhance the tool with additional features:
- HTTP/HTTPS response code checking
- WHOIS information retrieval
- Geolocation data
- Additional certificate validation
- Custom reporting formats

## License

This tool is provided as-is for network analysis and monitoring purposes. Use responsibly and in accordance with your organization's policies and applicable laws.

---

**Author**: AI Assistant  
**Version**: 1.0  
**Last Updated**: 2025