# Network Port Scanner

### Data Networks Project

I built this project for my Data Networks course to understand how port scanning
works and how we can use it to find open services on a network.

The scanner is written in Python and runs directly in the terminal. It checks
118 commonly used TCP ports and gives a basic idea of the security risks
associated with the open ports.

## What it can do

- Scan 118 TCP ports using multithreading
- Find open ports and their common services
- Look up DNS records
- Check website technology, SSL certificates and security headers
- Detect service versions and the OS using Nmap
- Calculate a basic risk score and give security recommendations
- Use DeepSeek to explain the threats in simple words

## Scan modes

| Mode | What it does |
| --- | --- |
| Quick Scan | Checks ports and gives a risk score |
| Website Scan | Also checks DNS, SSL and website information |
| Full Scan | Includes Nmap detection and optional DeepSeek threat analysis |

## How to run it

Run the following command inside the project folder.

```bash
python3 port_scanner.py
```

Select a scan mode and enter a website, hostname or IPv4 address. You can
try a quick scan on your own computer using `127.0.0.1`.

For the full scan, install Nmap if you want service and OS detection.
You may need elevated privileges for OS detection. The scanner also uses
`dig` when available to look up MX and NS records.

## DeepSeek setup (optional)

If you want to use the AI threat explanation, create a `.env` file from
the provided `.env.example` if you don't already have one.

```bash
cp .env.example .env
```

Add your API key.

```env
DEEPSEEK_API_KEY=your_api_key
DEEPSEEK_MODEL=deepseek-chat
```

The scanner will read the configuration automatically. The `.env` file
is ignored by Git so that your API key stays private. When enabled,
DeepSeek receives service and risk information from the scan.

## Project files

- `port_scanner.py` - Main code for scanning and displaying results
- `ports.py` - Port list, service categories, risk scores and recommendations
- `.env.example` - Example configuration for DeepSeek

## Limitations

The scanner covers a selected list of TCP ports. The risk score is based
on predefined rules, and a timeout may be shown as a closed port.
Service names and OS detection are estimates. This project is meant for
learning and basic network assessment.

Please only scan your own systems or networks you have permission to test.
