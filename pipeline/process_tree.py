import json
from typing import Any, Dict, List, Optional

class ProcessNode:
    def __init__(
        self,
        pid: str,
        parent_pid: Optional[str],
        image: str,
        parent_image: Optional[str],
        command_line: Optional[str],
        timestamp: str
    ):
        self.pid = pid
        self.parent_pid = parent_pid
        self.image = image
        self.parent_image = parent_image
        self.command_line = command_line
        self.timestamp = timestamp
        self.children: List['ProcessNode'] = []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pid": self.pid,
            "parent_pid": self.parent_pid,
            "image": self.image,
            "parent_image": self.parent_image,
            "command_line": self.command_line,
            "timestamp": self.timestamp,
            "children": [child.to_dict() for child in self.children]
        }


class ProcessTree:
    def __init__(self):
        self.nodes: Dict[str, ProcessNode] = {}
        self.roots: List[ProcessNode] = []

    def build_tree(self, events: List[Dict[str, Any]]) -> None:
        """
        Builds a process tree from Sysmon process creation events.
        Accepts a list of rich Behavior Objects or normalized logs.
        """
        # First pass: create nodes
        for event in events:
            # Check if this is a process creation event (Event ID 1)
            # Support both flat normalized logs and rich Behavior Objects
            event_id = event.get("event_id")
            behavior = event.get("behavior")
            
            if event_id == 1 or behavior == "CreateProcessInternal" or "process_id" in event:
                process_info = event.get("process", event)
                
                pid = process_info.get("pid") or process_info.get("process_id")
                if not pid:
                    continue
                pid = str(pid)

                # Avoid overwriting if we already recorded this process
                if pid not in self.nodes:
                    parent_pid = process_info.get("parent_pid") or process_info.get("parent_process_id")
                    if parent_pid is not None:
                        parent_pid = str(parent_pid)

                    node = ProcessNode(
                        pid=pid,
                        parent_pid=parent_pid,
                        image=process_info.get("image") or "Unknown",
                        parent_image=process_info.get("parent_image"),
                        command_line=process_info.get("command_line"),
                        timestamp=event.get("timestamp") or "Unknown"
                    )
                    self.nodes[pid] = node

        # Second pass: link parents and children
        for pid, node in self.nodes.items():
            parent_pid = node.parent_pid
            if parent_pid and parent_pid in self.nodes:
                self.nodes[parent_pid].children.append(node)
            else:
                # If parent doesn't exist in our logs, it's a root
                self.roots.append(node)

    def get_children(self, pid: str) -> List[Dict[str, Any]]:
        """Returns the immediate children of a given PID."""
        node = self.nodes.get(str(pid))
        if node:
            return [child.to_dict() for child in node.children]
        return []

    def get_parent(self, pid: str) -> Optional[Dict[str, Any]]:
        """Returns the parent of a given PID."""
        node = self.nodes.get(str(pid))
        if node and node.parent_pid:
            parent_node = self.nodes.get(node.parent_pid)
            if parent_node:
                return parent_node.to_dict()
        return None

    def export_tree(self) -> str:
        """Exports the entire tree as a JSON string."""
        return json.dumps([root.to_dict() for root in self.roots], indent=4)
        
    def format_ascii_tree(self) -> str:
        """Helper to print the tree in a visual ASCII format."""
        def _format_node(node: ProcessNode, prefix: str = "", is_last: bool = True) -> str:
            import os
            basename = os.path.basename(node.image) if node.image else "Unknown"
            result = f"{prefix}{'└── ' if is_last else '├── '}{basename}\n"
            
            child_prefix = prefix + ("    " if is_last else "│   ")
            for i, child in enumerate(node.children):
                result += _format_node(child, child_prefix, i == len(node.children) - 1)
            return result

        result = ""
        for i, root in enumerate(self.roots):
            result += _format_node(root, "", True)
        return result
