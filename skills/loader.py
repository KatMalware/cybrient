import os
import yaml
from dataclasses import dataclass, field
from typing import List, Optional

@dataclass
class Skill:
    name: str
    description: str
    instructions: str
    tools: List[str] = field(default_factory=list)
    priority_params: List[str] = field(default_factory=list)
    severity_override: Optional[str] = None

class SkillLoader:
    def __init__(self, skills_dir: str = None):
        if skills_dir is None:
            # Default to the directory where this file is located
            self.skills_dir = os.path.dirname(os.path.abspath(__file__))
        else:
            self.skills_dir = skills_dir
            
    def load_all(self) -> List[Skill]:
        """Load all skill definitions from the skills directory."""
        skills = []
        if not os.path.exists(self.skills_dir):
            return skills
            
        for root, _, files in os.walk(self.skills_dir):
            for file in files:
                if file.endswith('.md') or file.endswith('.yaml') or file.endswith('.yml'):
                    skill = self._load_skill_file(os.path.join(root, file))
                    if skill:
                        skills.append(skill)
        return skills
        
    def get_skill(self, name: str) -> Optional[Skill]:
        """Get a specific skill by name."""
        skills = self.load_all()
        for skill in skills:
            if skill.name == name:
                return skill
        return None
        
    def _load_skill_file(self, filepath: str) -> Optional[Skill]:
        """Parse a markdown file with YAML frontmatter or a pure YAML file."""
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                content = f.read()
                
            if content.startswith('---'):
                # Markdown with frontmatter
                parts = content.split('---', 2)
                if len(parts) >= 3:
                    frontmatter = yaml.safe_load(parts[1]) or {}
                    instructions = parts[2].strip()
                else:
                    frontmatter = {}
                    instructions = content
            else:
                # Assume pure YAML or pure Markdown without frontmatter
                if filepath.endswith('.yaml') or filepath.endswith('.yml'):
                    frontmatter = yaml.safe_load(content) or {}
                    instructions = frontmatter.get('instructions', '')
                else:
                    frontmatter = {}
                    instructions = content

            name = frontmatter.get('name')
            if not name:
                # Use folder name or filename without extension
                name = os.path.basename(os.path.dirname(filepath))
                if name == os.path.basename(self.skills_dir):
                    name = os.path.splitext(os.path.basename(filepath))[0]

            return Skill(
                name=name,
                description=frontmatter.get('description', ''),
                instructions=instructions,
                tools=frontmatter.get('tools', []),
                priority_params=frontmatter.get('priority_params', []),
                severity_override=frontmatter.get('severity_override')
            )
        except Exception as e:
            print(f"Error loading skill from {filepath}: {e}")
            return None
