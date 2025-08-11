param(
    [string]$InputFile = "input.txt",
    [string]$OutputFile = "network_analysis.xlsx",
    [int]$Workers = 10,
    [switch]$Help,
    [switch]$CreateSampleInput,
    [switch]$InstallDependencies
)

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$PythonScript = Join-Path $ScriptDir "dns_ip_analyzer.py"
$RequirementsFile = Join-Path $ScriptDir "requirements.txt"

function Write-ColorOutput {
    param([string]$Message, [string]$Color = "White")
    Write-Host $Message -ForegroundColor $Color
}

function Show-Help {
    Write-ColorOutput "=== DNS/IP Network Analyzer - PowerShell Wrapper ===" -Color Cyan
    Write-ColorOutput "" -Color White
    Write-ColorOutput "USAGE:" -Color Yellow
    Write-ColorOutput "  .\Run-DNSIPAnalyzer.ps1 [OPTIONS]" -Color White
    Write-ColorOutput "" -Color White
    Write-ColorOutput "OPTIONS:" -Color Yellow
    Write-ColorOutput "  -InputFile <path>        Input file (default: input.txt)" -Color White
    Write-ColorOutput "  -OutputFile <path>       Output Excel file (default: network_analysis.xlsx)" -Color White
    Write-ColorOutput "  -Workers <number>        Worker threads (default: 10)" -Color White
    Write-ColorOutput "  -Help                    Show this help" -Color White
    Write-ColorOutput "  -CreateSampleInput       Create sample input file" -Color White
    Write-ColorOutput "  -InstallDependencies     Install Python packages" -Color White
    Write-ColorOutput "" -Color White
    Write-ColorOutput "EXAMPLES:" -Color Yellow
    Write-ColorOutput "  .\Run-DNSIPAnalyzer.ps1" -Color White
    Write-ColorOutput "  .\Run-DNSIPAnalyzer.ps1 -InputFile targets.txt -Workers 20" -Color White
    Write-ColorOutput "  .\Run-DNSIPAnalyzer.ps1 -CreateSampleInput" -Color White
    Write-ColorOutput "  .\Run-DNSIPAnalyzer.ps1 -InstallDependencies" -Color White
}

function Test-PythonInstallation {
    $pythonVersion = python --version 2>$null
    if ($LASTEXITCODE -eq 0) {
        Write-ColorOutput "[+] Python found: $pythonVersion" -Color Green
        return $true
    }
    Write-ColorOutput "[-] Python not found" -Color Red
    return $false
}

function Install-PythonDependencies {
    Write-ColorOutput "Installing Python dependencies..." -Color Cyan
    
    if (Test-Path $RequirementsFile) {
        python -m pip install -r $RequirementsFile
    } else {
        python -m pip install pandas openpyxl
    }
    
    if ($LASTEXITCODE -eq 0) {
        Write-ColorOutput "[+] Dependencies installed successfully" -Color Green
        return $true
    }
    Write-ColorOutput "[-] Failed to install dependencies" -Color Red
    return $false
}

function Test-PythonDependencies {
    Write-ColorOutput "Checking Python dependencies..." -Color Cyan
    python -c "import pandas, openpyxl; print('OK')" 2>$null
    if ($LASTEXITCODE -eq 0) {
        Write-ColorOutput "[+] All dependencies available" -Color Green
        return $true
    }
    Write-ColorOutput "[-] Missing dependencies" -Color Red
    return $false
}

function New-SampleInputFile {
    param([string]$FilePath)
    
    Write-ColorOutput "Creating sample input file..." -Color Cyan
    
    $sampleContent = @"
# DNS/IP Network Analysis Input File
# Add one IP address or domain name per line
# Lines starting with # are comments

# Example IP addresses
8.8.8.8
1.1.1.1
208.67.222.222

# Example domain names
google.com
microsoft.com
github.com
cloudflare.com
openai.com
office365.com
azure.microsoft.com
"@
    
    try {
        $sampleContent | Out-File -FilePath $FilePath -Encoding UTF8
        Write-ColorOutput "[+] Sample input file created: $FilePath" -Color Green
        return $true
    }
    catch {
        Write-ColorOutput "[-] Failed to create sample input file" -Color Red
        return $false
    }
}

function Start-DNSIPAnalysis {
    param([string]$InputPath, [string]$OutputPath, [int]$WorkerCount)
    
    Write-ColorOutput "Starting DNS/IP analysis..." -Color Cyan
    Write-ColorOutput "Input: $InputPath" -Color White
    Write-ColorOutput "Output: $OutputPath" -Color White
    Write-ColorOutput "Workers: $WorkerCount" -Color White
    Write-ColorOutput "" -Color White
    
    python $PythonScript --input $InputPath --output $OutputPath --workers $WorkerCount
    
    if ($LASTEXITCODE -eq 0) {
        Write-ColorOutput "" -Color White
        Write-ColorOutput "[+] Analysis completed successfully!" -Color Green
        
        if (Test-Path $OutputPath) {
            Write-ColorOutput "[+] Excel report generated: $OutputPath" -Color Green
            
            $response = Read-Host "Open Excel report? (y/n)"
            if ($response -match '^[Yy]') {
                try {
                    Start-Process $OutputPath
                    Write-ColorOutput "[+] Opening Excel report..." -Color Green
                }
                catch {
                    Write-ColorOutput "Could not open Excel file. Please open manually: $OutputPath" -Color Yellow
                }
            }
        }
    } else {
        Write-ColorOutput "[-] Analysis failed with exit code: $LASTEXITCODE" -Color Red
    }
}

# Main execution
Write-ColorOutput "=== DNS/IP Network Analyzer ===" -Color Cyan
Write-ColorOutput "PowerShell Wrapper Script" -Color Cyan
Write-ColorOutput "" -Color White

if ($Help) {
    Show-Help
    exit 0
}

if ($CreateSampleInput) {
    $result = New-SampleInputFile -FilePath $InputFile
    exit $(if ($result) { 0 } else { 1 })
}

if ($InstallDependencies) {
    if (Test-PythonInstallation) {
        $result = Install-PythonDependencies
        exit $(if ($result) { 0 } else { 1 })
    } else {
        exit 1
    }
}

if (-not (Test-PythonInstallation)) {
    exit 1
}

if (-not (Test-Path $PythonScript)) {
    Write-ColorOutput "[-] Python script not found: $PythonScript" -Color Red
    exit 1
}

if (-not (Test-PythonDependencies)) {
    Write-ColorOutput "Run with -InstallDependencies to install packages" -Color Yellow
    exit 1
}

$InputPath = if ([System.IO.Path]::IsPathRooted($InputFile)) { $InputFile } else { Join-Path $ScriptDir $InputFile }
$OutputPath = if ([System.IO.Path]::IsPathRooted($OutputFile)) { $OutputFile } else { Join-Path $ScriptDir $OutputFile }

if (-not (Test-Path $InputPath)) {
    Write-ColorOutput "[-] Input file not found: $InputPath" -Color Red
    Write-ColorOutput "Run with -CreateSampleInput to create sample file" -Color Yellow
    exit 1
}

Start-DNSIPAnalysis -InputPath $InputPath -OutputPath $OutputPath -WorkerCount $Workers