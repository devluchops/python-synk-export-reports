#!/usr/bin/env python3
"""
Snyk Reports Exporter
Exports Snyk security reports to Excel format using the REST API.
"""

import os
import time
from datetime import datetime
from typing import Dict, List, Optional
from pathlib import Path

import requests
import pandas as pd
from dotenv import load_dotenv
from openpyxl.styles import PatternFill

# Load environment variables
load_dotenv()


class SnykExporter:
    """Snyk reports exporter using REST API"""
    
    def __init__(self, api_token: str):
        self.api_token = api_token
        self.base_url = os.getenv('SNYK_API_BASE_URL', 'https://api.snyk.io').rstrip('/')
        self.headers = {
            'Authorization': f'token {api_token}',
            'Content-Type': 'application/vnd.api+json'
        }
        self.output_dir = Path(os.getenv('OUTPUT_DIR', './exports'))
        self.output_dir.mkdir(exist_ok=True)
        self.rate_limit = int(os.getenv('API_RATE_LIMIT', '10'))
        self.rate_period = int(os.getenv('API_RATE_PERIOD', '60'))
        self.include_ignored = os.getenv('INCLUDE_IGNORED_ISSUES', 'false').lower() == 'true'
        self.export_format = os.getenv('EXPORT_FORMAT', 'xlsx').lower()
    
    def _make_request(self, endpoint: str, params: Dict = None) -> Dict:
        """Make API request with basic error handling"""
        if params is None:
            params = {}
        
        # Always add version parameter for REST API
        params['version'] = '2024-06-21'
        
        url = f"{self.base_url}/{endpoint.lstrip('/')}"
        response = requests.get(url, headers=self.headers, params=params)
        
        if response.status_code == 429:  # Rate limited
            wait_time = self.rate_period
            print(f"Rate limited. Waiting {wait_time} seconds...")
            time.sleep(wait_time)
            response = requests.get(url, headers=self.headers, params=params)
        
        response.raise_for_status()
        return response.json()
    
    def get_organizations(self) -> List[Dict]:
        """Get accessible organizations with detailed info"""
        try:
            # Get user info which includes organizations
            user_data = self._make_request('/v1/user/me')
            orgs = user_data.get('orgs', [])
            
            # Get detailed info for each org to get the slug
            detailed_orgs = []
            for org in orgs:
                try:
                    org_details = self._make_request(f'/rest/orgs/{org["id"]}')
                    org_data = org_details.get('data', {})
                    org_attributes = org_data.get('attributes', {})
                    
                    # Combine basic info with detailed attributes
                    detailed_org = {
                        'id': org['id'],
                        'name': org.get('name', org_attributes.get('name')),
                        'slug': org_attributes.get('slug', org['id'])  # Use slug if available, fallback to ID
                    }
                    detailed_orgs.append(detailed_org)
                except Exception as e:
                    print(f"Warning: Could not get details for org {org['id']}: {e}")
                    # Fallback to basic info
                    detailed_orgs.append({
                        'id': org['id'],
                        'name': org.get('name', f'Org-{org["id"]}'),
                        'slug': org['id']  # Fallback to ID
                    })
            
            print(f"✅ Successfully retrieved {len(detailed_orgs)} organizations")
            return detailed_orgs
        except requests.exceptions.HTTPError as e:
            print(f"❌ Error getting organizations: {e}")
            return []
    
    def get_projects(self, org_id: str) -> List[Dict]:
        """Get projects for organization using REST API"""
        try:
            all_projects = []
            params = {'limit': 100}
            
            data = self._make_request(f'/rest/orgs/{org_id}/projects', params)
            projects = data.get('data', [])
            all_projects.extend(projects)
            
            # Handle pagination if needed
            while data.get('links', {}).get('next'):
                next_url = data['links']['next'].replace(self.base_url, '')
                data = self._make_request(next_url)
                projects = data.get('data', [])
                all_projects.extend(projects)
            
            print(f"✅ Found {len(all_projects)} projects")
            return all_projects
            
        except requests.exceptions.HTTPError as e:
            if e.response.status_code == 403:
                print(f"⚠️  No access to organization {org_id} (403 Forbidden)")
            else:
                print(f"❌ Error getting projects for org {org_id}: {e}")
            return []
    
    def get_issues(self, org_id: str) -> List[Dict]:
        """Get ALL issues for organization using multiple strategies"""
        try:
            all_issues = []
            
            print("  Fetching ALL issues using multiple strategies...")
            
            # Strategy 1: Try to get all issues by severity level individually
            severity_levels = ['critical', 'high', 'medium', 'low', 'info']
            
            for severity in severity_levels:
                try:
                    print(f"    Fetching {severity} issues...")
                    severity_issues = []
                    
                    # Get first page for this severity
                    params = {'limit': 100, 'effective_severity_level': severity}
                    data = self._make_request(f'/rest/orgs/{org_id}/issues', params)
                    issues = data.get('data', [])
                    severity_issues.extend(issues)
                    
                    # Try pagination for this severity level
                    page_count = 1
                    max_pages = 50  # Increase significantly
                    
                    while data.get('links', {}).get('next') and page_count < max_pages:
                        try:
                            next_url = data['links']['next'].replace(self.base_url, '')
                            # Remove version parameter to avoid duplication
                            if '&version=' in next_url:
                                next_url = next_url.split('&version=')[0]
                            data = self._make_request(next_url)
                            new_issues = data.get('data', [])
                            if not new_issues:  # No more issues
                                break
                            severity_issues.extend(new_issues)
                            page_count += 1
                            print(f"      {severity}: {len(severity_issues)} issues so far...")
                        except Exception as e:
                            print(f"      Pagination stopped for {severity} at page {page_count}: {e}")
                            break
                    
                    print(f"    ✅ Found {len(severity_issues)} {severity} issues")
                    all_issues.extend(severity_issues)
                    
                except Exception as sev_e:
                    print(f"    ❌ Error fetching {severity} issues: {sev_e}")
                    continue
            
            # Strategy 2: If severity-based approach didn't work, try general approach with more aggressive pagination
            if len(all_issues) < 200:  # If we got less than expected, try general approach
                print("  Trying general approach with aggressive pagination...")
                try:
                    general_issues = []
                    params = {'limit': 100}
                    data = self._make_request(f'/rest/orgs/{org_id}/issues', params)
                    issues = data.get('data', [])
                    general_issues.extend(issues)
                    
                    # More aggressive pagination
                    page_count = 1
                    max_pages = 100  # Much higher limit
                    
                    while data.get('links', {}).get('next') and page_count < max_pages:
                        try:
                            print(f"    General fetch: {len(general_issues)} issues so far, page {page_count + 1}...")
                            next_url = data['links']['next'].replace(self.base_url, '')
                            # Clean up the URL
                            if '&version=' in next_url and next_url.count('version=') > 1:
                                parts = next_url.split('&')
                                clean_parts = []
                                version_added = False
                                for part in parts:
                                    if part.startswith('version='):
                                        if not version_added:
                                            clean_parts.append(part)
                                            version_added = True
                                    else:
                                        clean_parts.append(part)
                                next_url = '&'.join(clean_parts)
                            
                            data = self._make_request(next_url)
                            new_issues = data.get('data', [])
                            if not new_issues:
                                break
                            general_issues.extend(new_issues)
                            page_count += 1
                            
                            # Add delay to respect rate limiting
                            delay = self.rate_period / self.rate_limit
                            time.sleep(delay)
                            
                        except Exception as e:
                            print(f"    General pagination stopped at page {page_count}: {e}")
                            break
                    
                    # Use general issues if we got more
                    if len(general_issues) > len(all_issues):
                        print(f"  Using general approach results: {len(general_issues)} issues")
                        all_issues = general_issues
                    
                except Exception as e:
                    print(f"  General approach failed: {e}")
            
            # Remove duplicates and filter ignored issues if needed
            seen_ids = set()
            unique_issues = []
            for issue in all_issues:
                issue_id = issue.get('id')
                if issue_id and issue_id not in seen_ids:
                    # Check if we should include ignored issues
                    is_ignored = issue.get('attributes', {}).get('ignored', False)
                    if not self.include_ignored and is_ignored:
                        continue  # Skip ignored issues
                    
                    seen_ids.add(issue_id)
                    unique_issues.append(issue)
            
            print(f"✅ Found {len(unique_issues)} total unique issues")
            
            # Show breakdown by severity
            severity_breakdown = {}
            for issue in unique_issues:
                severity = issue.get('attributes', {}).get('effective_severity_level', 'unknown')
                severity_breakdown[severity] = severity_breakdown.get(severity, 0) + 1
            
            print("  Severity breakdown:")
            for sev, count in sorted(severity_breakdown.items()):
                print(f"    {sev}: {count}")
            
            return unique_issues
            
        except requests.exceptions.HTTPError as e:
            if e.response.status_code == 403:
                print(f"⚠️  No access to issues for organization {org_id} (403 Forbidden)")
            else:
                print(f"❌ Error getting issues for org {org_id}: {e}")
            return []
    
    def export_reports(self, org_id: Optional[str] = None) -> str:
        """Export all reports to configured format"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_file = self.output_dir / f"snyk_reports_{timestamp}.{self.export_format}"
        
        print("Fetching organizations...")
        orgs = self.get_organizations()
        
        if not orgs:
            raise ValueError("No organizations found or accessible")
        
        # Filter to specific org if requested
        if org_id:
            orgs = [org for org in orgs if org['id'] == org_id]
            if not orgs:
                raise ValueError(f"Organization {org_id} not found in accessible organizations")
        
        print(f"Processing {len(orgs)} organization(s)")
        
        all_vulnerabilities = []
        all_projects = []
        processed_orgs = 0
        
        for org in orgs:
            org_id = org['id']
            org_name = org.get('name', f'Org-{org_id}')
            
            print(f"\n📁 Processing organization: {org_name}")
            
            # Get projects
            projects = self.get_projects(org_id)
            
            # Get all issues for this organization
            issues = self.get_issues(org_id)
            
            # Skip organization if no access to projects or issues
            if not projects and not issues:
                print(f"⏭️  Skipping {org_name} - no accessible data")
                continue
            
            processed_orgs += 1
            
            # Create project lookup for issue relationships
            project_lookup = {p['id']: p for p in projects}
            
            # Process issues
            for issue in issues:
                try:
                    attributes = issue.get('attributes', {})
                    relationships = issue.get('relationships', {})
                    
                    # Get project info from relationships
                    scan_item = relationships.get('scan_item', {}).get('data', {})
                    project_id = scan_item.get('id', '')
                    project_info = project_lookup.get(project_id, {})
                    project_attributes = project_info.get('attributes', {})
                    project_name = project_attributes.get('name', f'Project-{project_id}')
                    
                    # Extract vulnerability data
                    issue_id = issue.get('id')
                    # Create proper Snyk URL format using the org slug
                    org_slug = org.get('slug', org_id)
                    link_url = f'https://app.snyk.io/org/{org_slug}/project/{project_id}' if project_id else f'https://app.snyk.io/org/{org_slug}'
                    
                    issue_data = {
                        'Organization': org_name,
                        'Project': project_name,
                        'Issue ID': issue_id,
                        'Link': link_url,
                        'Title': attributes.get('title', ''),
                        'Type': attributes.get('type', ''),
                        'Severity': attributes.get('effective_severity_level', ''),
                        'Status': attributes.get('status', ''),
                        'Created': attributes.get('created_at', ''),
                        'Updated': attributes.get('updated_at', ''),
                        'Description': (attributes.get('description', '')[:200] + '...') if len(attributes.get('description', '')) > 200 else attributes.get('description', ''),
                        'Ignored': attributes.get('ignored', False)
                    }
                    
                    # Add severity score if available
                    severities = attributes.get('severities', [])
                    if severities:
                        primary_severity = next((s for s in severities if s.get('type') == 'primary'), severities[0])
                        issue_data['CVSS Score'] = primary_severity.get('score', '')
                        issue_data['CVSS Vector'] = primary_severity.get('vector', '')
                    
                    # Add problem details if available
                    problems = attributes.get('problems', [])
                    if problems:
                        problem_ids = [p.get('id', '') for p in problems]
                        issue_data['Problem IDs'] = ', '.join(problem_ids)
                    
                    all_vulnerabilities.append(issue_data)
                    
                except Exception as e:
                    print(f"    Error processing issue {issue.get('id', 'unknown')}: {str(e)}")
                    continue
            
            # Process projects summary
            for project in projects:
                try:
                    project_attributes = project.get('attributes', {})
                    project_issues = [i for i in issues if i.get('relationships', {}).get('scan_item', {}).get('data', {}).get('id') == project['id']]
                    
                    project_id = project['id']
                    project_info = {
                        'Organization': org_name,
                        'Project': project_attributes.get('name', f'Project-{project_id}'),
                        'Project ID': project_id,
                        'Type': project_attributes.get('type', 'Unknown'),
                        'Created': project_attributes.get('created', ''),
                        'Total Issues': len(project_issues),
                        'Critical Issues': len([i for i in project_issues if i.get('attributes', {}).get('effective_severity_level') == 'critical']),
                        'High Issues': len([i for i in project_issues if i.get('attributes', {}).get('effective_severity_level') == 'high']),
                        'Medium Issues': len([i for i in project_issues if i.get('attributes', {}).get('effective_severity_level') == 'medium']),
                        'Low Issues': len([i for i in project_issues if i.get('attributes', {}).get('effective_severity_level') == 'low']),
                        'Open Issues': len([i for i in project_issues if i.get('attributes', {}).get('status') == 'open']),
                        'Resolved Issues': len([i for i in project_issues if i.get('attributes', {}).get('status') == 'resolved'])
                    }
                    all_projects.append(project_info)
                    
                except Exception as e:
                    print(f"    Error processing project {project.get('id', 'unknown')}: {str(e)}")
                    continue
        
        # Create Excel file
        print(f"\n📊 Creating Excel report...")
        print(f"- Total issues: {len(all_vulnerabilities)}")
        print(f"- Total projects: {len(all_projects)}")
        
        with pd.ExcelWriter(output_file, engine='openpyxl') as writer:
            # Issues sheet
            if all_vulnerabilities:
                df_issues = pd.DataFrame(all_vulnerabilities)
                df_issues.to_excel(writer, sheet_name='Issues', index=False)
                
                # Get the worksheet to apply formatting
                worksheet = writer.sheets['Issues']
                
                # Define colors for different states
                resolved_color = PatternFill(start_color='D4F6D4', end_color='D4F6D4', fill_type='solid')  # Light Green for resolved
                
                severity_colors = {
                    'critical': PatternFill(start_color='FFCCCB', end_color='FFCCCB', fill_type='solid'),  # Light Red
                    'high': PatternFill(start_color='FFE4E1', end_color='FFE4E1', fill_type='solid'),      # Misty Rose
                    'medium': PatternFill(start_color='FFEFD5', end_color='FFEFD5', fill_type='solid'),   # Papaya Whip
                    'low': PatternFill(start_color='FFFACD', end_color='FFFACD', fill_type='solid'),      # Lemon Chiffon
                    'info': PatternFill(start_color='E6F3FF', end_color='E6F3FF', fill_type='solid')      # Very Light Blue
                }
                
                # Apply colors to entire rows based on status and severity
                if 'Status' in df_issues.columns and 'Severity' in df_issues.columns:
                    for row_num in range(2, len(df_issues) + 2):  # Start from row 2 (after header)
                        row_idx = row_num - 2  # Convert to DataFrame index
                        status = df_issues.iloc[row_idx]['Status']
                        severity = df_issues.iloc[row_idx]['Severity']
                        
                        # Choose color based on status first, then severity
                        if status and status.lower() == 'resolved':
                            fill_color = resolved_color
                        elif severity and severity.lower() in severity_colors:
                            fill_color = severity_colors[severity.lower()]
                        else:
                            continue  # Skip if no matching color
                        
                        # Color the entire row
                        for col_num in range(1, len(df_issues.columns) + 1):
                            cell = worksheet.cell(row=row_num, column=col_num)
                            cell.fill = fill_color
                
                # Make links clickable in Issues sheet
                if 'Link' in df_issues.columns:
                    link_col = df_issues.columns.get_loc('Link') + 1  # Excel columns are 1-indexed
                    for row_num, link in enumerate(df_issues['Link'], start=2):  # Start from row 2 (after header)
                        if link and link.startswith('http'):
                            cell = worksheet.cell(row=row_num, column=link_col)
                            cell.hyperlink = link
                            cell.value = link  # Show the actual URL
                            cell.style = "Hyperlink"
            else:
                pd.DataFrame({'Message': ['No issues found']}).to_excel(writer, sheet_name='Issues', index=False)
            
            # Projects sheet (without links)
            if all_projects:
                df_projects = pd.DataFrame(all_projects)
                df_projects.to_excel(writer, sheet_name='Projects', index=False)
                
                # Get the worksheet to apply formatting
                worksheet_projects = writer.sheets['Projects']
                
                # Apply softer colors to severity columns in Projects sheet
                severity_columns = ['Critical Issues', 'High Issues', 'Medium Issues', 'Low Issues']
                colors = [
                    PatternFill(start_color='FFCCCB', end_color='FFCCCB', fill_type='solid'),  # Light Red - Critical
                    PatternFill(start_color='FFE4E1', end_color='FFE4E1', fill_type='solid'),  # Misty Rose - High
                    PatternFill(start_color='FFEFD5', end_color='FFEFD5', fill_type='solid'),  # Papaya Whip - Medium
                    PatternFill(start_color='FFFACD', end_color='FFFACD', fill_type='solid')   # Lemon Chiffon - Low
                ]
                
                for col_name, color in zip(severity_columns, colors):
                    if col_name in df_projects.columns:
                        col_idx = df_projects.columns.get_loc(col_name) + 1  # Excel columns are 1-indexed
                        for row_num in range(2, len(df_projects) + 2):  # Start from row 2 (after header)
                            cell = worksheet_projects.cell(row=row_num, column=col_idx)
                            if cell.value and int(cell.value) > 0:  # Only color if there are issues
                                cell.fill = color
            else:
                pd.DataFrame({'Message': ['No projects found']}).to_excel(writer, sheet_name='Projects', index=False)
        
        print(f"\n✅ Export completed!")
        print(f"📁 File saved: {output_file}")
        print(f"📊 Exported {len(all_vulnerabilities)} issues from {len(all_projects)} projects")
        
        return str(output_file)


def main():
    """Main function"""
    print("🚀 Snyk Reports Exporter")
    print("=" * 30)
    
    # Get API token
    api_token = os.getenv('SNYK_API_TOKEN')
    if not api_token:
        print("❌ Error: SNYK_API_TOKEN environment variable not set")
        print("Please set your Snyk API token in the .env file")
        return
    
    # Get optional org ID
    org_id = os.getenv('SNYK_ORG_ID')
    if org_id:
        print(f"🎯 Targeting specific organization: {org_id}")
    
    try:
        # Create exporter and run
        exporter = SnykExporter(api_token)
        exporter.export_reports(org_id)
        
    except Exception as e:
        print(f"❌ Error: {str(e)}")


if __name__ == '__main__':
    main()