.PHONY: export install clean

# Export Snyk reports
export:
	python export_snyk_reports.py

# Install dependencies
install:
	pip install -r requirements.txt

# Clean export files
clean:
	rm -f exports/*.xlsx

# Default target
.DEFAULT_GOAL := export