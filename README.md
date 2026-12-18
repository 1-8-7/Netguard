# Netguard
Here is a comprehensive Termux script to detect, analyze, and disconnect unauthorized remote connections on Android.  Prerequisites Root Access: Required to disconnect connections via iptables/nftables and view detailed socket owners. Without root, you can only view connections. Termux: Installed on Android.

#!/data/data/com.termux/files/usr/bin/bash

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Configuration
LOCAL_SUBNETS=("127.0.0.0/8" "10.0.0.0/8" "172.16.0.0/12" "192.168.0.0/16" "169.254.0.0/16")
BLOCKED_IPS_FILE="/data/data/com.termux/files/home/.blocked_ips"
LOG_FILE="/data/data/com.termux/files/home/.netguard.log"

# Initialize
init_env() {
    if [[ ! -f "$BLOCKED_IPS_FILE" ]]; then
        touch "$BLOCKED_IPS_FILE"
    fi
    
    # Check for root
    if [[ $EUID -ne 0 ]]; then
        echo -e "${YELLOW}Warning: Running without root. Disconnect functionality will be limited to local firewall rules if available, or simulation only.${NC}"
        ROOT_MODE=0
    else
        ROOT_MODE=1
    fi
}

# Detect Local IP Addresses
get_local_ips() {
    local ips=()
    while IFS= read -r ip; do
        ips+=("$ip")
    done < <(ip -o -4 addr show | awk '{print $4}' | cut -d/ -f1 | grep -v "127.0.0.1")
    echo "${ips[@]}"
}

# Check if IP is private/local
is_local_ip() {
    local ip=$1
    for subnet in "${LOCAL_SUBNETS[@]}"; do
        if [[ "$ip" == *"$subnet"* ]]; then
            # Rough check for private ranges
            case "$ip" in
                127.*|10.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*|192.168.*|169.254.*)
                    return 0
                    ;;
            esac
        fi
    done
    return 1
}

# List Remote Connections
list_remote_connections() {
    echo -e "${CYAN}=== Active Remote Connections ===${NC}"
    echo -e "${CYAN}Filtering out loopback and private LAN IPs...${NC}\n"
    
    # Use ss if available, else netstat
    if command -v ss &> /dev/null; then
        CONN_CMD="ss -tunap"
    else
        CONN_CMD="netstat -tunap"
    fi

    # Extract connections, filter local, sort by remote IP
    $CONN_CMD 2>/dev/null | grep -E "^\s*(tcp|udp)" | awk '{print $1, $3, $4, $6, $7}' | \
    while read -r proto local_addr remote_addr state pid; do
        # Extract IP from remote_addr (format: ip:port or [ip]:port)
        remote_ip=$(echo "$remote_addr" | sed 's/.*\[\([0-9.]*\)\].*/\1/' | sed 's/^\[\(.*\)\]$/\1/' | cut -d: -f1)
        
        # Skip if empty or local
        [[ -z "$remote_ip" ]] && continue
        is_local_ip "$remote_ip" && continue
        
        # Check if already blocked
        if grep -q "$remote_ip" "$BLOCKED_IPS_FILE" 2>/dev/null; then
            status="${RED}[BLOCKED]${NC}"
        else
            status="${GREEN}[ACTIVE]${NC}"
        fi

        # Get process name if available
        proc_name=$(ps -p "$pid" -o comm= 2>/dev/null || echo "unknown")

        printf "%-10s %-15s %-15s %-10s PID:%-6s %s\n" "$status" "$remote_ip" "$remote_addr" "$state" "$pid" "$proc_name"
    done
}

# Block an IP
block_ip() {
    local ip=$1
    local reason="${2:-manual}"
    
    if is_local_ip "$ip"; then
        echo -e "${RED}Error: Cannot block local/private IP range: $ip${NC}"
        return 1
    fi

    if grep -q "$ip" "$BLOCKED_IPS_FILE" 2>/dev/null; then
        echo -e "${YELLOW}IP $ip is already in the block list.${NC}"
        return 0
    fi

    echo "$ip" >> "$BLOCKED_IPS_FILE"
    echo -e "${GREEN}Added $ip to block list.${NC}"

    # Apply Firewall Rules if Root
    if [[ $ROOT_MODE -eq 1 ]]; then
        # Ensure chain exists
        iptables -N NETGUARD 2>/dev/null || true
        iptables -A NETGUARD -j RETURN 2>/dev/null || true
        
        # Drop inbound
        iptables -I INPUT -d "$ip" -j NETGUARD 2>/dev/null
        # Drop outbound
        iptables -I OUTPUT -s "$ip" -j NETGUARD 2>/dev/null
        
        # Kill existing connections to this IP (using ss)
        if command -v ss &> /dev/null; then
            ss -K dst "$ip" 2>/dev/null && echo "Active sockets to $ip killed."
        fi
        
        echo -e "${GREEN}Firewall rules applied for $ip.${NC}"
        log_action "BLOCKED $ip ($reason)"
    else
        echo -e "${YELLOW}Root access required to apply iptables rules. IP added to list only.${NC}"
    fi
}

# Unblock an IP
unblock_ip() {
    local ip=$1
    if grep -q "$ip" "$BLOCKED_IPS_FILE" 2>/dev/null; then
        sed -i "/^$ip$/d" "$BLOCKED_IPS_FILE"
        if [[ $ROOT_MODE -eq 1 ]]; then
            iptables -D INPUT -d "$ip" -j NETGUARD 2>/dev/null
            iptables -D OUTPUT -s "$ip" -j NETGUARD 2>/dev/null
            echo -e "${GREEN}Unblocked $ip and removed firewall rules.${NC}"
        else
            echo -e "${GREEN}Removed $ip from local block list.${NC}"
        fi
        log_action "UNBLOCKED $ip"
    else
        echo -e "${RED}IP $ip not in block list.${NC}"
    fi
}

# Show Blocked List
show_blocked() {
    echo -e "${CYAN}=== Currently Blocked IPs ===${NC}"
    if [[ -s "$BLOCKED_IPS_FILE" ]]; then
        cat "$BLOCKED_IPS_FILE"
    else
        echo "No IPs currently blocked."
    fi
}

# Log Action
log_action() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" >> "$LOG_FILE"
}

# Main Menu
main_menu() {
    clear
    echo -e "${CYAN}
    __  __           _     ___  ____  
   |  \/  |         | |   / _ \|  _ \ 
   | |\/| | ___  ___| |  | | | | |_) |
   | |  | |/ _ \/ _ \ |  | | | |  __/ 
   | |  | |  __/  __/ |  | |_| | |    
   |_|  |_|\___|\___|_|   \___/|_|    
   Remote Connection Guard             ${NC}"
    
    echo "1. List Remote Connections"
    echo "2. Block IP"
    echo "3. Unblock IP"
    echo "4. Show Blocked List"
    echo "5. Auto-Scan & Block New Foreign IPs (Interactive)"
    echo "6. Exit"
    echo -e "${NC}"
    read -p "Select option [1-6]: " choice

    case $choice in
        1)
            list_remote_connections
            pause
            ;;
        2)
            read -p "Enter IP to block: " ip
            read -p "Reason (optional): " reason
            block_ip "$ip" "$reason"
            pause
            ;;
        3)
            read -p "Enter IP to unblock: " ip
            unblock_ip "$ip"
            pause
            ;;
        4)
            show_blocked
            pause
            ;;
        5)
            auto_scan
            pause
            ;;
        6)
            exit 0
            ;;
        *)
            echo "Invalid option."
            sleep 1
            ;;
    esac
}

# Auto Scan: Detects new foreign IPs and prompts to block
auto_scan() {
    echo -e "${YELLOW}Starting Auto-Scan...${NC}"
    echo "Press Ctrl+C to stop."
    local last_scan=""
    while true; do
        # Get current foreign IPs
        current_ips=$(list_remote_connections | grep -v "===" | awk '{print $2}' | sort -u)
        
        if [[ "$current_ips" != "$last_scan" ]]; then
            for ip in $current_ips; do
                if ! grep -q "$ip" "$BLOCKED_IPS_FILE" 2>/dev/null; then
                    echo -e "${RED}New Foreign IP Detected: $ip${NC}"
                    read -p "Block $ip? [y/n] (default: n): " confirm
                    if [[ "$confirm" =~ ^[Yy]$ ]]; then
                        block_ip "$ip" "auto-scan"
                    fi
                fi
            done
            last_scan="$current_ips"
        fi
        sleep 5
    done
}

pause() {
    echo -e "\nPress Enter to continue..."
    read -r
}

# Run
init_env
main_menu


----How to use---
copy and paste below context into Termux:

nano netguard.sh

# Paste the script above

# Ctrl+O to save, Ctrl+X to exit

make it executable:

chmod +x netguard.sh

Run as root: 

su
cd /data/data/com.termux/files/home
./netguard.sh

*Note: proot may be an option for gaining root privilege's within your android device without rooting it. 

