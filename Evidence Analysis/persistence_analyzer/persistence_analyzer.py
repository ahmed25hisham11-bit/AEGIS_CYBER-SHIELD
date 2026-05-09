#!/usr/bin/env python3
"""
Cross-Platform Persistence Analysis Tool
Detects persistence mechanisms across Windows, macOS, and Linux
"""

import os
import sys
import json
import subprocess
import platform
from datetime import datetime
from pathlib import Path
import re
import hashlib
try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False
from collections import defaultdict

class PersistenceAnalyzer:
    def __init__(self):
        self.system = platform.system()
        self.results = {
            'system_info': {},
            'registry_run_keys': [],
            'services': [],
            'scheduled_tasks': [],
            'auto_start_mechanisms': [],
            'hidden_persistence': [],
            'persistence_to_process': [],
            'persistence_to_file': [],
            'summary': {
                'total_detected': 0,
                'suspicious_count': 0,
                'techniques': []
            }
        }
        self.suspicious_patterns = [
            r'.*\.tmp\.exe$',
            r'.*%TEMP%.*',
            r'.*powershell.*-enc.*',
            r'.*cmd\.exe.*/c.*',
            r'.*wscript.*',
            r'.*cscript.*',
            r'.*\.vbs$',
            r'.*\.bat$',
            r'.*rundll32.*',
            r'.*regsvr32.*',
            r'.*mshta.*',
            r'.*bitsadmin.*',
            r'.*certutil.*',
            r'.*base64.*',
            r'.*eval.*',
            r'.*exec.*',
        ]
        
    def get_system_info(self):
        """Gather system information"""
        self.results['system_info'] = {
            'platform': self.system,
            'hostname': platform.node(),
            'username': os.getenv('USER') or os.getenv('USERNAME', 'Unknown'),
            'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'python_version': sys.version,
            'architecture': platform.machine()
        }
        
    def calculate_file_hash(self, file_path):
        """Calculate SHA256 hash of a file"""
        try:
            if os.path.exists(file_path):
                sha256 = hashlib.sha256()
                with open(file_path, 'rb') as f:
                    for chunk in iter(lambda: f.read(4096), b""):
                        sha256.update(chunk)
                return sha256.hexdigest()
        except:
            pass
        return None
    
    def check_file_info(self, file_path):
        """Get file information"""
        try:
            if os.path.exists(file_path):
                stat = os.stat(file_path)
                return {
                    'exists': True,
                    'path': file_path,
                    'size': stat.st_size,
                    'created': datetime.fromtimestamp(stat.st_ctime).strftime("%Y-%m-%d %H:%M:%S"),
                    'modified': datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                    'hash': self.calculate_file_hash(file_path),
                    'is_hidden': file_path.startswith('.') or os.path.basename(file_path).startswith('.')
                }
        except Exception as e:
            return {'exists': False, 'error': str(e)}
        return {'exists': False}
    
    def check_suspicious(self, entry_data):
        """Check if entry matches suspicious patterns"""
        suspicious_flags = []
        data_str = str(entry_data).lower()
        
        for pattern in self.suspicious_patterns:
            if re.search(pattern, data_str, re.IGNORECASE):
                suspicious_flags.append(f"Matches pattern: {pattern}")
        
        # Check for obfuscation
        if any(x in data_str for x in ['-enc', '-e ', 'frombase64', '-w hidden']):
            suspicious_flags.append("Obfuscated command detected")
        
        # Check for download/execution
        if any(x in data_str for x in ['downloadfile', 'downloadstring', 'webclient', 'curl', 'wget']):
            suspicious_flags.append("Downloads content from internet")
        
        # Check for base64
        if re.search(r'[A-Za-z0-9+/]{50,}={0,2}', data_str):
            suspicious_flags.append("Contains Base64 encoded data")
        
        return suspicious_flags
    
    def analyze_windows_registry_run_keys(self):
        """Analyze Windows Registry Run Keys"""
        if self.system != 'Windows':
            return
        
        try:
            import winreg
            
            run_keys = [
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce"),
                (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
                (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
            ]
            
            for hive, key_path, description in run_keys:
                try:
                    key = winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
                    num_values = winreg.QueryInfoKey(key)[1]
                    
                    for i in range(num_values):
                        try:
                            value_name, value_data, value_type = winreg.EnumValue(key, i)
                            suspicious = self.check_suspicious(value_data)
                            
                            entry = {
                                'registry_path': f"{self._get_hive_name(hive)}\\{key_path}",
                                'key_name': value_name if value_name else "(Default)",
                                'value': str(value_data),
                                'type': self._get_value_type_name(value_type),
                                'description': description,
                                'suspicious': suspicious if suspicious else None,
                                'technique': 'Registry Run Key'
                            }
                            
                            # Extract file path if present
                            if any(ext in str(value_data).lower() for ext in ['.exe', '.dll', '.bat', '.vbs', '.ps1']):
                                file_path = self._extract_file_path(str(value_data))
                                if file_path:
                                    file_info = self.check_file_info(file_path)
                                    entry['file_info'] = file_info
                                    if file_info.get('exists'):
                                        entry['persistence_to_file'] = file_path
                            
                            self.results['registry_run_keys'].append(entry)
                            self.results['summary']['total_detected'] += 1
                            if suspicious:
                                self.results['summary']['suspicious_count'] += 1
                                
                        except Exception as e:
                            continue
                    
                    winreg.CloseKey(key)
                except Exception as e:
                    continue
                    
        except ImportError:
            print("[!]  Windows registry module not available")
        except Exception as e:
            print(f"[!]  Error analyzing registry: {e}")
    
    # ------------------------------------------------------------------
    # JSON-based Registry Analysis
    # ------------------------------------------------------------------
    def analyze_registry_json_file(self, json_path):
        """
        Analyze a pre-collected registry dump stored as JSON.

        Expected JSON format (array of objects):
          [
            { "system_info": { ... } },          # optional first element
            {
              "full_path": "HKEY_LOCAL_MACHINE\\...",
              "description": "...",
              "last_modified": "...",
              "num_values": N,
              "num_subkeys": N,
              "values": [
                { "name": "...", "data": "...", "type": "...", "suspicious": null|[...] }
              ]
            },
            ...
          ]
        """
        print(f"[*] Loading registry data from: {json_path}")
        try:
            with open(json_path, 'r', encoding='utf-8') as f:
                raw = json.load(f)
        except FileNotFoundError:
            print(f"[X] File not found: {json_path}")
            return
        except json.JSONDecodeError as e:
            print(f"[X] JSON parse error in {json_path}: {e}")
            return
        except Exception as e:
            print(f"[X] Error reading {json_path}: {e}")
            return

        if not isinstance(raw, list):
            print(f"[X] Expected a JSON array at top level, got {type(raw).__name__}")
            return

        run_key_paths = {
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        }
        services_prefix = r"SYSTEM\CurrentControlSet\Services"

        processed = 0
        for item in raw:
            if not isinstance(item, dict):
                continue

            # ── System info element ──────────────────────────────────
            if 'system_info' in item and 'full_path' not in item:
                si = item['system_info']
                # Merge / update system info without overwriting existing live data
                for k, v in si.items():
                    if k not in self.results['system_info']:
                        self.results['system_info'][k] = v
                self.results['system_info']['json_source'] = json_path
                continue

            full_path = item.get('full_path', '')
            description = item.get('description', '')
            last_modified = item.get('last_modified', '')
            values = item.get('values', [])

            if not full_path:
                continue

            processed += 1

            # Determine path suffix (strip hive prefix)
            path_suffix = full_path
            for hive_prefix in (
                'HKEY_LOCAL_MACHINE\\',
                'HKEY_CURRENT_USER\\',
                'HKEY_USERS\\',
                'HKEY_CLASSES_ROOT\\',
                'HKEY_CURRENT_CONFIG\\',
            ):
                if full_path.upper().startswith(hive_prefix.upper()):
                    path_suffix = full_path[len(hive_prefix):]
                    break

            # ── Classify and route ──────────────────────────────────
            is_run_key = any(
                path_suffix.upper() == rk.upper() for rk in run_key_paths
            )
            is_service = path_suffix.upper().startswith(services_prefix.upper())

            if is_run_key:
                self._process_json_run_key(full_path, description, last_modified, values)
            elif is_service:
                self._process_json_service(full_path, description, last_modified, values)
            else:
                self._process_json_generic(full_path, description, last_modified, values)

        print(f"    Processed {processed} registry key entries from JSON")

    # ------------------------------------------------------------------
    def _process_json_run_key(self, full_path, description, last_modified, values):
        """Process a Run/RunOnce registry key from JSON data."""
        for val in values:
            val_name = val.get('name', '(Default)')
            val_data = val.get('data', '')
            val_type = val.get('type', '')
            pre_suspicious = val.get('suspicious')  # may already be set by collector

            # Re-check suspicious patterns on top of pre-existing flags
            suspicious = self.check_suspicious(val_data)
            if isinstance(pre_suspicious, list):
                suspicious = list(set(suspicious + pre_suspicious))
            elif pre_suspicious and pre_suspicious is not None:
                suspicious.append(str(pre_suspicious))

            entry = {
                'source': 'registry_json',
                'registry_path': full_path,
                'key_name': val_name,
                'value': str(val_data),
                'type': val_type,
                'description': description,
                'last_modified': last_modified,
                'suspicious': suspicious if suspicious else None,
                'technique': 'Registry Run Key (JSON)',
            }

            # Try to resolve the file
            if any(ext in str(val_data).lower() for ext in ['.exe', '.dll', '.bat', '.vbs', '.ps1']):
                file_path = self._extract_file_path(str(val_data))
                if file_path:
                    file_info = self.check_file_info(file_path)
                    entry['file_info'] = file_info
                    if file_info.get('exists'):
                        entry['persistence_to_file'] = file_path

            self.results['registry_run_keys'].append(entry)
            self.results['summary']['total_detected'] += 1
            if suspicious:
                self.results['summary']['suspicious_count'] += 1

    # ------------------------------------------------------------------
    def _process_json_service(self, full_path, description, last_modified, values):
        """Process a Windows Service registry key from JSON data."""
        # Extract key fields from values list
        val_map = {v.get('name', ''): v for v in values}

        image_path_val = val_map.get('ImagePath', {})
        image_path = image_path_val.get('data', '')

        start_val = val_map.get('Start', {})
        start_types = {'0': 'Boot', '1': 'System', '2': 'Auto', '3': 'Manual', '4': 'Disabled'}
        start_type_name = start_types.get(str(start_val.get('data', '')), 'Unknown')

        display_name_val = val_map.get('DisplayName', {})
        display_name = display_name_val.get('data', '')

        # Service name = last segment of the path
        service_name = full_path.rstrip('\\').split('\\')[-1]

        suspicious = self.check_suspicious(image_path)
        # Collect pre-existing suspicious flags from any value
        for v in values:
            pre = v.get('suspicious')
            if isinstance(pre, list):
                suspicious = list(set(suspicious + pre))
            elif pre and pre is not None:
                suspicious.append(str(pre))

        entry = {
            'source': 'registry_json',
            'service_name': service_name,
            'display_name': display_name,
            'image_path': image_path,
            'start_type': start_type_name,
            'last_modified': last_modified,
            'description': description,
            'technique': 'Windows Service (JSON)',
            'all_values': {v.get('name'): v.get('data') for v in values},
        }

        if suspicious:
            entry['suspicious'] = suspicious
            self.results['summary']['suspicious_count'] += 1

        if image_path:
            clean_path = self._extract_file_path(image_path) or image_path
            file_info = self.check_file_info(clean_path)
            entry['file_info'] = file_info
            if file_info.get('exists'):
                entry['persistence_to_file'] = clean_path

        self.results['services'].append(entry)
        self.results['summary']['total_detected'] += 1

    # ------------------------------------------------------------------
    def _process_json_generic(self, full_path, description, last_modified, values):
        """Process any other registry key from JSON data."""
        suspicious = []
        for v in values:
            suspicious.extend(self.check_suspicious(v.get('data', '')))
            pre = v.get('suspicious')
            if isinstance(pre, list):
                suspicious = list(set(suspicious + pre))
            elif pre and pre is not None:
                suspicious.append(str(pre))

        entry = {
            'source': 'registry_json',
            'registry_path': full_path,
            'description': description,
            'last_modified': last_modified,
            'technique': 'Registry Key (JSON)',
            'values': values,
            'suspicious': list(set(suspicious)) if suspicious else None,
        }

        self.results['auto_start_mechanisms'].append(entry)
        self.results['summary']['total_detected'] += 1
        if suspicious:
            self.results['summary']['suspicious_count'] += 1
    
    def _get_hive_name(self, hive):
        """Get registry hive name"""
        try:
            import winreg
            hives = {
                winreg.HKEY_LOCAL_MACHINE: "HKEY_LOCAL_MACHINE",
                winreg.HKEY_CURRENT_USER: "HKEY_CURRENT_USER",
            }
            return hives.get(hive, "UNKNOWN")
        except:
            return "UNKNOWN"
    
    def _get_value_type_name(self, value_type):
        """Get registry value type name"""
        try:
            import winreg
            types = {
                winreg.REG_BINARY: "REG_BINARY",
                winreg.REG_DWORD: "REG_DWORD",
                winreg.REG_EXPAND_SZ: "REG_EXPAND_SZ",
                winreg.REG_MULTI_SZ: "REG_MULTI_SZ",
                winreg.REG_SZ: "REG_SZ",
            }
            return types.get(value_type, f"Unknown({value_type})")
        except:
            return "Unknown"
    
    def _extract_file_path(self, data_str):
        """Extract file path from registry value"""
        # Try to extract path from quotes
        if '"' in data_str:
            parts = data_str.split('"')
            for part in parts:
                if any(ext in part.lower() for ext in ['.exe', '.dll', '.bat', '.vbs', '.ps1']):
                    return part.strip()
        
        # Try to extract first word that looks like a path
        words = data_str.split()
        for word in words:
            if any(ext in word.lower() for ext in ['.exe', '.dll', '.bat', '.vbs', '.ps1']):
                return word.strip()
        
        return None
    
    def analyze_macos_launch_agents(self):
        """Analyze macOS LaunchAgents and LaunchDaemons"""
        if self.system != 'Darwin':
            return
        
        launch_paths = [
            (os.path.expanduser("~/Library/LaunchAgents"), "User LaunchAgents", "LaunchAgent"),
            ("/Library/LaunchAgents", "System LaunchAgents", "LaunchAgent"),
            ("/Library/LaunchDaemons", "System LaunchDaemons", "LaunchDaemon"),
            ("/System/Library/LaunchAgents", "System LaunchAgents (System)", "LaunchAgent"),
            ("/System/Library/LaunchDaemons", "System LaunchDaemons (System)", "LaunchDaemon"),
        ]
        
        for launch_dir, description, technique in launch_paths:
            if os.path.exists(launch_dir):
                try:
                    for plist_file in os.listdir(launch_dir):
                        if plist_file.endswith('.plist'):
                            plist_path = os.path.join(launch_dir, plist_file)
                            self._analyze_plist_file(plist_path, description, technique)
                except PermissionError:
                    continue
                except Exception as e:
                    continue
    
    def _analyze_plist_file(self, plist_path, description, technique):
        """Analyze a plist file for persistence"""
        try:
            # Use plutil to convert plist to JSON
            result = subprocess.run(
                ['plutil', '-convert', 'json', '-o', '-', plist_path],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            if result.returncode == 0:
                plist_data = json.loads(result.stdout)
                
                entry = {
                    'plist_path': plist_path,
                    'description': description,
                    'technique': technique,
                    'plist_data': plist_data,
                    'file_info': self.check_file_info(plist_path)
                }
                
                # Extract ProgramArguments or Program
                program_args = plist_data.get('ProgramArguments', [])
                program = plist_data.get('Program', '')
                
                if program_args:
                    entry['program'] = ' '.join(program_args)
                    entry['executable'] = program_args[0] if program_args else ''
                elif program:
                    entry['program'] = program
                    entry['executable'] = program
                
                # Check for RunAtLoad
                if plist_data.get('RunAtLoad', False):
                    entry['auto_start'] = True
                
                # Check for KeepAlive
                if plist_data.get('KeepAlive', False):
                    entry['keep_alive'] = True
                
                # Check for suspicious patterns
                program_str = entry.get('program', '')
                suspicious = self.check_suspicious(program_str)
                if suspicious:
                    entry['suspicious'] = suspicious
                    self.results['summary']['suspicious_count'] += 1
                
                # Link to file
                if entry.get('executable'):
                    file_info = self.check_file_info(entry['executable'])
                    if file_info.get('exists'):
                        entry['persistence_to_file'] = entry['executable']
                        entry['file_executable_info'] = file_info
                
                # Check if hidden
                if plist_path.startswith('.') or os.path.basename(plist_path).startswith('.'):
                    entry['is_hidden'] = True
                    self.results['hidden_persistence'].append(entry)
                
                self.results['auto_start_mechanisms'].append(entry)
                self.results['summary']['total_detected'] += 1
                
        except subprocess.TimeoutExpired:
            pass
        except json.JSONDecodeError:
            pass
        except Exception as e:
            pass
    
    def analyze_services(self):
        """Analyze system services"""
        try:
            if self.system == 'Windows':
                self._analyze_windows_services()
            elif self.system == 'Darwin':
                self._analyze_macos_services()
            elif self.system == 'Linux':
                self._analyze_linux_services()
        except Exception as e:
            print(f"[!]  Error analyzing services: {e}")
    
    def _analyze_windows_services(self):
        """Analyze Windows services"""
        try:
            import winreg
            services_key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY
            )
            
            num_subkeys = winreg.QueryInfoKey(services_key)[0]
            
            for i in range(min(num_subkeys, 100)):  # Limit to first 100
                try:
                    service_name = winreg.EnumKey(services_key, i)
                    service_key = winreg.OpenKey(services_key, service_name)
                    
                    # Get ImagePath
                    try:
                        image_path, _ = winreg.QueryValueEx(service_key, "ImagePath")
                    except:
                        image_path = None
                    
                    # Get Start type
                    try:
                        start_type, _ = winreg.QueryValueEx(service_key, "Start")
                        start_types = {0: "Boot", 1: "System", 2: "Auto", 3: "Manual", 4: "Disabled"}
                        start_type_name = start_types.get(start_type, "Unknown")
                    except:
                        start_type_name = "Unknown"
                    
                    winreg.CloseKey(service_key)
                    
                    if image_path:
                        entry = {
                            'service_name': service_name,
                            'image_path': str(image_path),
                            'start_type': start_type_name,
                            'technique': 'Windows Service',
                            'file_info': self.check_file_info(str(image_path))
                        }
                        
                        suspicious = self.check_suspicious(image_path)
                        if suspicious:
                            entry['suspicious'] = suspicious
                            self.results['summary']['suspicious_count'] += 1
                        
                        if entry['file_info'].get('exists'):
                            entry['persistence_to_file'] = str(image_path)
                        
                        self.results['services'].append(entry)
                        self.results['summary']['total_detected'] += 1
                        
                except:
                    continue
            
            winreg.CloseKey(services_key)
        except Exception as e:
            pass
    
    def _analyze_macos_services(self):
        """Analyze macOS services using launchctl"""
        try:
            # Get all loaded services
            result = subprocess.run(
                ['launchctl', 'list'],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')[1:]  # Skip header
                for line in lines:
                    parts = line.split()
                    if len(parts) >= 3:
                        pid = parts[0]
                        status = parts[1]
                        service_name = ' '.join(parts[2:])
                        
                        entry = {
                            'service_name': service_name,
                            'pid': pid if pid != '-' else None,
                            'status': status,
                            'technique': 'macOS Service (launchctl)'
                        }
                        
                        # Try to get more info
                        try:
                            info_result = subprocess.run(
                                ['launchctl', 'list', service_name],
                                capture_output=True,
                                text=True,
                                timeout=5
                            )
                            if info_result.returncode == 0:
                                entry['details'] = info_result.stdout
                        except:
                            pass
                        
                        self.results['services'].append(entry)
                        self.results['summary']['total_detected'] += 1
        except Exception as e:
            pass
    
    def _analyze_linux_services(self):
        """Analyze Linux services"""
        try:
            # Try systemd
            if os.path.exists('/etc/systemd/system'):
                for service_file in os.listdir('/etc/systemd/system'):
                    if service_file.endswith('.service'):
                        service_path = os.path.join('/etc/systemd/system', service_file)
                        self._analyze_systemd_service(service_path)
        except:
            pass
    
    def _analyze_systemd_service(self, service_path):
        """Analyze a systemd service file"""
        try:
            with open(service_path, 'r') as f:
                content = f.read()
            
            entry = {
                'service_path': service_path,
                'service_name': os.path.basename(service_path),
                'technique': 'Linux Systemd Service',
                'file_info': self.check_file_info(service_path)
            }
            
            # Extract ExecStart
            exec_match = re.search(r'ExecStart=(.+)', content)
            if exec_match:
                exec_path = exec_match.group(1).strip()
                entry['executable'] = exec_path
                entry['file_info'] = self.check_file_info(exec_path)
                
                suspicious = self.check_suspicious(exec_path)
                if suspicious:
                    entry['suspicious'] = suspicious
                    self.results['summary']['suspicious_count'] += 1
                
                if entry['file_info'].get('exists'):
                    entry['persistence_to_file'] = exec_path
            
            self.results['services'].append(entry)
            self.results['summary']['total_detected'] += 1
        except:
            pass
    
    def analyze_scheduled_tasks(self):
        """Analyze scheduled tasks/cron jobs"""
        try:
            if self.system == 'Windows':
                self._analyze_windows_tasks()
            elif self.system == 'Darwin':
                self._analyze_macos_cron()
            elif self.system == 'Linux':
                self._analyze_linux_cron()
        except Exception as e:
            print(f"[!]  Error analyzing scheduled tasks: {e}")
    
    def _analyze_windows_tasks(self):
        """Analyze Windows scheduled tasks"""
        try:
            result = subprocess.run(
                ['schtasks', '/query', '/fo', 'csv', '/v'],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')[1:]  # Skip header
                for line in lines:
                    if line.strip():
                        parts = line.split(',')
                        if len(parts) >= 2:
                            task_name = parts[0].strip('"')
                            task_path = parts[1].strip('"') if len(parts) > 1 else ''
                            
                            entry = {
                                'task_name': task_name,
                                'task_path': task_path,
                                'technique': 'Windows Scheduled Task',
                                'raw_output': line
                            }
                            
                            suspicious = self.check_suspicious(task_path)
                            if suspicious:
                                entry['suspicious'] = suspicious
                                self.results['summary']['suspicious_count'] += 1
                            
                            if task_path and os.path.exists(task_path):
                                entry['file_info'] = self.check_file_info(task_path)
                                entry['persistence_to_file'] = task_path
                            
                            self.results['scheduled_tasks'].append(entry)
                            self.results['summary']['total_detected'] += 1
        except Exception as e:
            pass
    
    def _analyze_macos_cron(self):
        """Analyze macOS cron jobs"""
        cron_paths = [
            os.path.expanduser("~/Library/LaunchAgents"),
            "/etc/crontab",
            "/etc/cron.d",
            "/var/at/jobs",
        ]
        
        # User crontab
        try:
            result = subprocess.run(
                ['crontab', '-l'],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode == 0 and result.stdout.strip():
                for line in result.stdout.strip().split('\n'):
                    if line.strip() and not line.startswith('#'):
                        entry = {
                            'cron_entry': line,
                            'source': 'user crontab',
                            'technique': 'macOS Cron Job',
                            'suspicious': self.check_suspicious(line)
                        }
                        self.results['scheduled_tasks'].append(entry)
                        self.results['summary']['total_detected'] += 1
                        if entry['suspicious']:
                            self.results['summary']['suspicious_count'] += 1
        except:
            pass
        
        # System crontab
        if os.path.exists('/etc/crontab'):
            try:
                with open('/etc/crontab', 'r') as f:
                    for line in f:
                        if line.strip() and not line.startswith('#'):
                            entry = {
                                'cron_entry': line.strip(),
                                'source': '/etc/crontab',
                                'technique': 'macOS Cron Job',
                                'suspicious': self.check_suspicious(line)
                            }
                            self.results['scheduled_tasks'].append(entry)
                            self.results['summary']['total_detected'] += 1
                            if entry['suspicious']:
                                self.results['summary']['suspicious_count'] += 1
            except:
                pass
    
    def _analyze_linux_cron(self):
        """Analyze Linux cron jobs"""
        cron_paths = [
            "/etc/crontab",
            "/etc/cron.d",
            "/var/spool/cron/crontabs",
        ]
        
        for cron_path in cron_paths:
            if os.path.exists(cron_path):
                try:
                    if os.path.isfile(cron_path):
                        with open(cron_path, 'r') as f:
                            for line in f:
                                if line.strip() and not line.startswith('#'):
                                    entry = {
                                        'cron_entry': line.strip(),
                                        'source': cron_path,
                                        'technique': 'Linux Cron Job',
                                        'suspicious': self.check_suspicious(line)
                                    }
                                    self.results['scheduled_tasks'].append(entry)
                                    self.results['summary']['total_detected'] += 1
                                    if entry['suspicious']:
                                        self.results['summary']['suspicious_count'] += 1
                    elif os.path.isdir(cron_path):
                        for file in os.listdir(cron_path):
                            file_path = os.path.join(cron_path, file)
                            if os.path.isfile(file_path):
                                with open(file_path, 'r') as f:
                                    for line in f:
                                        if line.strip() and not line.startswith('#'):
                                            entry = {
                                                'cron_entry': line.strip(),
                                                'source': file_path,
                                                'technique': 'Linux Cron Job',
                                                'suspicious': self.check_suspicious(line)
                                            }
                                            self.results['scheduled_tasks'].append(entry)
                                            self.results['summary']['total_detected'] += 1
                                            if entry['suspicious']:
                                                self.results['summary']['suspicious_count'] += 1
                except PermissionError:
                    continue
                except Exception as e:
                    continue
    
    def link_persistence_to_processes(self):
        """Link persistence entries to running processes"""
        if not PSUTIL_AVAILABLE:
            print("    [!]  psutil not available, skipping process linking")
            return
        
        try:
            running_processes = {}
            for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline']):
                try:
                    info = proc.info
                    if info['exe']:
                        running_processes[info['exe']] = {
                            'pid': info['pid'],
                            'name': info['name'],
                            'cmdline': ' '.join(info['cmdline']) if info['cmdline'] else ''
                        }
                except:
                    continue
            
            # Link registry run keys
            for entry in self.results['registry_run_keys']:
                file_path = entry.get('persistence_to_file')
                if file_path and file_path in running_processes:
                    link = {
                        'persistence_type': 'Registry Run Key',
                        'persistence_entry': entry.get('key_name'),
                        'file_path': file_path,
                        'process': running_processes[file_path]
                    }
                    self.results['persistence_to_process'].append(link)
            
            # Link services
            for entry in self.results['services']:
                file_path = entry.get('persistence_to_file') or entry.get('image_path') or entry.get('executable')
                if file_path:
                    # Try exact match first
                    if file_path in running_processes:
                        link = {
                            'persistence_type': 'Service',
                            'persistence_entry': entry.get('service_name'),
                            'file_path': file_path,
                            'process': running_processes[file_path]
                        }
                        self.results['persistence_to_process'].append(link)
                    else:
                        # Try partial match
                        for proc_path, proc_info in running_processes.items():
                            if file_path in proc_path or proc_path in file_path:
                                link = {
                                    'persistence_type': 'Service',
                                    'persistence_entry': entry.get('service_name'),
                                    'file_path': file_path,
                                    'process': proc_info
                                }
                                self.results['persistence_to_process'].append(link)
                                break
            
            # Link auto-start mechanisms
            for entry in self.results['auto_start_mechanisms']:
                file_path = entry.get('persistence_to_file') or entry.get('executable')
                if file_path and file_path in running_processes:
                    link = {
                        'persistence_type': entry.get('technique', 'Auto-start'),
                        'persistence_entry': entry.get('plist_path') or entry.get('description'),
                        'file_path': file_path,
                        'process': running_processes[file_path]
                    }
                    self.results['persistence_to_process'].append(link)
            
            # Link scheduled tasks
            for entry in self.results['scheduled_tasks']:
                file_path = entry.get('persistence_to_file')
                if file_path and file_path in running_processes:
                    link = {
                        'persistence_type': 'Scheduled Task',
                        'persistence_entry': entry.get('task_name') or entry.get('cron_entry'),
                        'file_path': file_path,
                        'process': running_processes[file_path]
                    }
                    self.results['persistence_to_process'].append(link)
                    
        except Exception as e:
            print(f"[!]  Error linking to processes: {e}")
    
    def detect_hidden_persistence(self):
        """Detect hidden persistence mechanisms"""
        # Check for hidden files in common persistence locations
        hidden_locations = []
        
        if self.system == 'Darwin':
            hidden_locations = [
                os.path.expanduser("~/Library/LaunchAgents"),
                "/Library/LaunchAgents",
                "/Library/LaunchDaemons",
            ]
        elif self.system == 'Linux':
            hidden_locations = [
                "/etc/cron.d",
                "/var/spool/cron/crontabs",
            ]
        
        for location in hidden_locations:
            if os.path.exists(location):
                try:
                    for item in os.listdir(location):
                        item_path = os.path.join(location, item)
                        if item.startswith('.') or os.path.basename(item).startswith('.'):
                            entry = {
                                'path': item_path,
                                'is_hidden': True,
                                'location': location,
                                'file_info': self.check_file_info(item_path)
                            }
                            self.results['hidden_persistence'].append(entry)
                            self.results['summary']['total_detected'] += 1
                except:
                    continue
    
    def generate_summary(self):
        """Generate summary of detected persistence techniques"""
        techniques = set()
        
        for entry in self.results['registry_run_keys']:
            techniques.add('Registry Run Key')
        
        for entry in self.results['services']:
            techniques.add(entry.get('technique', 'Service'))
        
        for entry in self.results['scheduled_tasks']:
            techniques.add(entry.get('technique', 'Scheduled Task'))
        
        for entry in self.results['auto_start_mechanisms']:
            techniques.add(entry.get('technique', 'Auto-start'))
        
        self.results['summary']['techniques'] = list(techniques)
        self.results['summary']['registry_run_keys_count'] = len(self.results['registry_run_keys'])
        self.results['summary']['services_count'] = len(self.results['services'])
        self.results['summary']['scheduled_tasks_count'] = len(self.results['scheduled_tasks'])
        self.results['summary']['auto_start_count'] = len(self.results['auto_start_mechanisms'])
        self.results['summary']['hidden_persistence_count'] = len(self.results['hidden_persistence'])
        self.results['summary']['linked_to_processes'] = len(self.results['persistence_to_process'])
    
    def analyze_all(self):
        """Run complete persistence analysis"""
        print("=" * 80)
        print("Cross-Platform Persistence Analysis Tool")
        print("=" * 80)
        print()
        
        self.get_system_info()
        print(f"[*] System: {self.results['system_info']['platform']}")
        print(f"[*] Hostname: {self.results['system_info']['hostname']}")
        print(f"[*] User: {self.results['system_info']['username']}")
        print()
        
        # Analyze Registry Run Keys (Windows)
        if self.system == 'Windows':
            print("[*] Analyzing Registry Run Keys...")
            self.analyze_windows_registry_run_keys()
            print(f"    Found {len(self.results['registry_run_keys'])} registry run key entries")
        
        # Analyze Services
        print("[*] Analyzing Services...")
        self.analyze_services()
        print(f"    Found {len(self.results['services'])} services")
        
        # Analyze Scheduled Tasks / Cron
        print("[*] Analyzing Scheduled Tasks / Cron Jobs...")
        self.analyze_scheduled_tasks()
        print(f"    Found {len(self.results['scheduled_tasks'])} scheduled tasks")
        
        # Analyze Auto-start Mechanisms (macOS)
        if self.system == 'Darwin':
            print("[*] Analyzing macOS LaunchAgents and LaunchDaemons...")
            self.analyze_macos_launch_agents()
            print(f"    Found {len(self.results['auto_start_mechanisms'])} auto-start mechanisms")
        
        # Detect Hidden Persistence
        print("[*] Detecting Hidden Persistence...")
        self.detect_hidden_persistence()
        print(f"    Found {len(self.results['hidden_persistence'])} hidden persistence entries")
        
        # Link to Processes
        print("[*] Linking Persistence to Running Processes...")
        self.link_persistence_to_processes()
        print(f"    Linked {len(self.results['persistence_to_process'])} entries to running processes")
        
        # Generate Summary
        self.generate_summary()
        
        print()
        print("=" * 80)
        print("Analysis Complete!")
        print("=" * 80)
        print()
        self.print_summary()
        
        return self.results
    
    def print_summary(self):
        """Print analysis summary"""
        summary = self.results['summary']
        print("SUMMARY:")
        print(f"  Total Persistence Techniques Detected: {summary['total_detected']}")
        print(f"  Suspicious Entries: {summary['suspicious_count']}")
        print(f"  Registry Run Keys: {summary.get('registry_run_keys_count', 0)}")
        print(f"  Services: {summary.get('services_count', 0)}")
        print(f"  Scheduled Tasks: {summary.get('scheduled_tasks_count', 0)}")
        print(f"  Auto-start Mechanisms: {summary.get('auto_start_count', 0)}")
        print(f"  Hidden Persistence: {summary.get('hidden_persistence_count', 0)}")
        print(f"  Linked to Running Processes: {summary.get('linked_to_processes', 0)}")
        print()
        print("Detected Techniques:")
        for technique in summary.get('techniques', []):
            print(f"  - {technique}")
        print()
        
        if summary['suspicious_count'] > 0:
            print("[!!!] SUSPICIOUS ENTRIES DETECTED!")
            print("   Review the detailed output below.")
            print()
    
    def save_results(self, filename="persistence_analysis.json"):
        """Save results to JSON file"""
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(self.results, f, indent=2, ensure_ascii=False)
            print(f"[v] Results saved to {filename}")
            return True
        except Exception as e:
            print(f"[X] Failed to save results: {str(e)}")
            return False
    
    def print_detailed_results(self):
        """Print detailed results"""
        print("\n" + "=" * 80)
        print("DETAILED RESULTS")
        print("=" * 80)
        
        # Registry Run Keys
        if self.results['registry_run_keys']:
            print("\n[REGISTRY RUN KEYS]")
            for entry in self.results['registry_run_keys']:
                print(f"  Key: {entry.get('key_name')}")
                print(f"  Path: {entry.get('registry_path')}")
                print(f"  Value: {entry.get('value')}")
                if entry.get('suspicious'):
                    print(f"  [!!!] SUSPICIOUS: {', '.join(entry['suspicious'])}")
                if entry.get('persistence_to_file'):
                    print(f"  File: {entry['persistence_to_file']}")
                print()
        
        # Services
        if self.results['services']:
            print("\n[SERVICES]")
            for entry in self.results['services'][:20]:  # Show first 20
                print(f"  Service: {entry.get('service_name')}")
                if entry.get('image_path'):
                    print(f"  Image Path: {entry.get('image_path')}")
                if entry.get('start_type'):
                    print(f"  Start Type: {entry.get('start_type')}")
                if entry.get('suspicious'):
                    print(f"  [!!!] SUSPICIOUS: {', '.join(entry['suspicious'])}")
                print()
        
        # Scheduled Tasks
        if self.results['scheduled_tasks']:
            print("\n[SCHEDULED TASKS / CRON]")
            for entry in self.results['scheduled_tasks']:
                if entry.get('task_name'):
                    print(f"  Task: {entry.get('task_name')}")
                if entry.get('cron_entry'):
                    print(f"  Cron Entry: {entry.get('cron_entry')}")
                if entry.get('suspicious'):
                    print(f"  [!!!] SUSPICIOUS: {', '.join(entry['suspicious'])}")
                print()
        
        # Auto-start Mechanisms
        if self.results['auto_start_mechanisms']:
            print("\n[AUTO-START MECHANISMS]")
            for entry in self.results['auto_start_mechanisms']:
                print(f"  Plist: {entry.get('plist_path')}")
                if entry.get('executable'):
                    print(f"  Executable: {entry.get('executable')}")
                if entry.get('suspicious'):
                    print(f"  [!!!] SUSPICIOUS: {', '.join(entry['suspicious'])}")
                print()
        
        # Hidden Persistence
        if self.results['hidden_persistence']:
            print("\n[HIDDEN PERSISTENCE]")
            for entry in self.results['hidden_persistence']:
                print(f"  Path: {entry.get('path')}")
                print(f"  Location: {entry.get('location')}")
                print()
        
        # Persistence to Process Links
        if self.results['persistence_to_process']:
            print("\n[PERSISTENCE LINKED TO PROCESSES]")
            for link in self.results['persistence_to_process']:
                print(f"  Type: {link.get('persistence_type')}")
                print(f"  Entry: {link.get('persistence_entry')}")
                print(f"  File: {link.get('file_path')}")
                if link.get('process'):
                    proc = link['process']
                    print(f"  Process: PID {proc.get('pid')} - {proc.get('name')}")
                print()


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Cross-Platform Persistence Analysis Tool"
    )
    parser.add_argument(
        '--json', '-j',
        metavar='FILE',
        help='Path to a pre-collected registry JSON file (e.g. registry_analysis.json). '
             'If omitted, the tool checks for registry_analysis.json in the current directory '
             'and also performs live system analysis.',
        default=None,
    )
    parser.add_argument(
        '--live', '-l',
        action='store_true',
        help='Force live system analysis even if a JSON file is specified.',
    )
    parser.add_argument(
        '--output', '-o',
        metavar='FILE',
        help='Save results to this JSON file (skips the interactive prompt).',
        default=None,
    )
    args = parser.parse_args()

    analyzer = PersistenceAnalyzer()

    # ── Resolve JSON source ──────────────────────────────────────────
    json_path = args.json
    if json_path is None:
        default_json = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            'registry_analysis.json'
        )
        if os.path.exists(default_json):
            json_path = default_json
            print(f"[*] Auto-detected registry JSON: {json_path}")

    try:
        # ── JSON-based analysis (always if file is available) ────────
        if json_path:
            print("=" * 80)
            print("Registry JSON Analysis")
            print("=" * 80)
            print()
            analyzer.get_system_info()          # still collect live system meta
            analyzer.analyze_registry_json_file(json_path)

        # ── Live system analysis ─────────────────────────────────────
        if args.live or json_path is None:
            results = analyzer.analyze_all()
        else:
            # Just run the parts that don't need admin / live registry
            print()
            print("[*] Analyzing Scheduled Tasks / Cron Jobs...")
            analyzer.analyze_scheduled_tasks()
            print(f"    Found {len(analyzer.results['scheduled_tasks'])} scheduled tasks")

            print("[*] Detecting Hidden Persistence...")
            analyzer.detect_hidden_persistence()
            print(f"    Found {len(analyzer.results['hidden_persistence'])} hidden persistence entries")

            print("[*] Linking Persistence to Running Processes...")
            analyzer.link_persistence_to_processes()
            print(f"    Linked {len(analyzer.results['persistence_to_process'])} entries to running processes")

            analyzer.generate_summary()

            print()
            print("=" * 80)
            print("Analysis Complete!")
            print("=" * 80)
            print()
            analyzer.print_summary()

        # ── Detailed output ─────────────────────────────────────────
        analyzer.print_detailed_results()

        # ── Save results ─────────────────────────────────────────────
        output_file = args.output if args.output else "persistence_analysis.json"
        analyzer.save_results(output_file)

    except KeyboardInterrupt:
        print("\n\n[!] Analysis interrupted by user.")
        sys.exit(0)
    except Exception as e:
        print(f"\n[X] Error during analysis: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
