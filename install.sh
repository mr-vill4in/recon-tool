pip install requests beautifulsoup4 pyyaml dnspython rich
# Install subfinder
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# Install amass
go install -v github.com/OWASP/Amass/v3/...@master

# Install assetfinder
go install -v github.com/tomnomnom/assetfinder@latest

# Install waybackurls
go install -v github.com/tomnomnom/waybackurls@latest

# Install gau
go install -v github.com/lc/gau/v2/cmd/gau@latest

# Install gospider
go install -v github.com/jaeles-project/gospider@latest

# Install nuclei
go install -v github.com/projectdiscovery/nuclei/v2/cmd/nuclei@latest

# Install nmap (package manager dependent)
# Ubuntu/Debian: sudo apt-get install nmap
# CentOS/RHEL: sudo yum install nmap
# macOS: brew install nmap

# Install dirsearch
git clone https://github.com/maurosoria/dirsearch.git
cd dirsearch && pip install -r requirements.txt

# Install theHarvester
git clone https://github.com/laramies/theHarvester.git
cd theHarvester && pip3 install -r requirements.txt

# Install metagoofil
git clone https://github.com/laramies/metagoofil.git
