import json
import os
from dataclasses import dataclass, field, asdict
from typing import List, Dict

@dataclass
class MCPServerConfig:
    name: str
    command: str
    args: List[str]
    env: Dict[str, str] = field(default_factory=dict)
    enabled: bool = True
    # Optional allowlist: only expose these MCP tool names (empty = all).
    allowed_tools: List[str] = field(default_factory=list)

class MCPConfigManager:
    def __init__(self, config_path: str = None):
        self.config_path = config_path or os.path.join(os.path.dirname(__file__), 'mcp_servers.json')
        
    def load(self) -> List[MCPServerConfig]:
        if not os.path.exists(self.config_path):
            return []
            
        try:
            with open(self.config_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
                
            configs = []
            for item in data:
                configs.append(MCPServerConfig(
                    name=item.get('name', ''),
                    command=item.get('command', ''),
                    args=item.get('args', []),
                    env=item.get('env', {}),
                    enabled=item.get('enabled', True),
                    allowed_tools=item.get('allowed_tools', [])
                ))
            return configs
        except Exception as e:
            print(f"Error loading MCP config from {self.config_path}: {e}")
            return []
            
    def save(self, configs: List[MCPServerConfig]):
        os.makedirs(os.path.dirname(os.path.abspath(self.config_path)), exist_ok=True)
        try:
            with open(self.config_path, 'w', encoding='utf-8') as f:
                json.dump([asdict(c) for c in configs], f, indent=4)
        except Exception as e:
            print(f"Error saving MCP config to {self.config_path}: {e}")
