# Snyk Reports Exporter

Export all your Snyk security issues to Excel with color-coded severity levels and clickable links.

## Features

- 📊 **Complete Export** - All issues (critical, high, medium, low) from all projects
- 🎨 **Color-Coded** - Visual severity levels with soft colors
- 🔗 **Clickable Links** - Direct links to issues in Snyk Web UI
- ✅ **Status Aware** - Resolved issues highlighted in green
- 📈 **Project Summary** - Issue counts by project and severity

## Quick Start

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Configure API token:**
   ```bash
   cp .env.example .env
   # Edit .env and add your SNYK_API_TOKEN
   ```

3. **Run export:**
   ```bash
   make
   ```

## Configuration

Create a `.env` file with your settings:

```env
# Required
SNYK_API_TOKEN=your_snyk_api_token_here

# Optional
SNYK_ORG_ID=optional_specific_org_id
OUTPUT_DIR=./exports
SNYK_API_BASE_URL=https://api.snyk.io
API_RATE_LIMIT=10
API_RATE_PERIOD=60
INCLUDE_IGNORED_ISSUES=false
EXPORT_FORMAT=xlsx
```

### Configuration Options

- **`SNYK_API_TOKEN`** - Your Snyk API token (required)
- **`SNYK_ORG_ID`** - Specific organization ID (optional)
- **`OUTPUT_DIR`** - Directory for export files (default: `./exports`)
- **`SNYK_API_BASE_URL`** - API base URL (default: `https://api.snyk.io`)
- **`API_RATE_LIMIT`** - Requests per period (default: `10`)
- **`API_RATE_PERIOD`** - Rate limit period in seconds (default: `60`)
- **`INCLUDE_IGNORED_ISSUES`** - Include ignored issues (default: `false`)
- **`EXPORT_FORMAT`** - Output format (default: `xlsx`)

### Getting Your Snyk API Token

1. Go to [Snyk Account Settings](https://app.snyk.io/account)
2. Copy your API token
3. Add it to your `.env` file

## Output

Generates an Excel file with two sheets:

### Issues Sheet
- **Color-coded rows** by severity (critical=red, high=pink, medium=orange, low=yellow)
- **Green rows** for resolved issues
- **Clickable links** to view issues in Snyk
- Complete issue details (title, description, CVSS, etc.)

### Projects Sheet  
- Project overview with issue counts
- **Color-coded cells** for severity counts
- Project metadata and statistics

## Commands

```bash
make          # Export reports
make install  # Install dependencies  
make clean    # Remove old exports
```

## Requirements

- Python 3.7+
- Snyk API token
- Internet connection

## Example Output

The tool exports all issues from your Snyk organization:

```
✅ Found 881 total unique issues
  Severity breakdown:
    critical: 23
    high: 175
    medium: 272
    low: 411
```

## Author

**DevLuchOps** (Luis Alberto Valencia Avellaneda)

## License

MIT License - see [LICENSE](LICENSE) file for details.