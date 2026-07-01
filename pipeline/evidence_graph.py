import json
from typing import Any, Dict, List, Optional
import networkx as nx

class EvidenceGraph:
    def __init__(self):
        self.graph = nx.DiGraph()

    def _add_node(self, node_id: str, node_type: str, metadata: Dict[str, Any]) -> None:
        """Adds a node to the graph if it doesn't exist, updating metadata."""
        if not node_id:
            return
        if not self.graph.has_node(node_id):
            self.graph.add_node(node_id, type=node_type, **metadata)
        else:
            # Update existing metadata where present
            for k, v in metadata.items():
                if v is not None:
                    self.graph.nodes[node_id][k] = v

    def _add_edge(self, source_id: str, target_id: str, relation: str, metadata: Dict[str, Any] = None) -> None:
        """Adds an edge representing an action between nodes."""
        if not source_id or not target_id:
            return
        if metadata is None:
            metadata = {}
        self.graph.add_edge(source_id, target_id, relation=relation, **metadata)

    def build_graph(self, events: List[Dict[str, Any]]) -> None:
        """
        Builds the evidence graph from a list of behavior objects.
        """
        for event in events:
            # 1. Process Extraction
            process_info = event.get("process", {})
            process_id = process_info.get("pid")
            process_image = process_info.get("image")
            
            if not process_id:
                continue
            
            process_node_id = f"process_{process_id}"
            
            # Create Process Node
            self._add_node(
                process_node_id,
                node_type="process",
                metadata={
                    "pid": process_id, 
                    "image": process_image, 
                    "command_line": process_info.get("command_line"),
                    "user": process_info.get("user")
                }
            )

            # Link parent process if available
            parent_pid = process_info.get("parent_pid")
            if parent_pid:
                parent_node_id = f"process_{parent_pid}"
                self._add_node(
                    parent_node_id, 
                    node_type="process", 
                    metadata={"pid": parent_pid, "image": process_info.get("parent_image")}
                )
                self._add_edge(parent_node_id, process_node_id, relation="created")

            timestamp = event.get("timestamp")
            behavior = event.get("behavior")
            orig_fields = event.get("original_fields", {})

            # 2. Registry Extraction
            registry_info = event.get("registry")
            if registry_info and registry_info.get("path"):
                reg_id = f"registry_{registry_info['path']}"
                self._add_node(reg_id, node_type="registry", metadata=registry_info)
                self._add_edge(process_node_id, reg_id, relation="modified", metadata={"timestamp": timestamp})

            # 3. Network Extraction
            network_info = event.get("network")
            if network_info:
                if network_info.get("domain"):
                    net_id = f"network_{network_info['domain']}"
                    self._add_node(net_id, node_type="network", metadata=network_info)
                    self._add_edge(process_node_id, net_id, relation="connected", metadata={"timestamp": timestamp})
                elif network_info.get("destination_ip"):
                    net_id = f"network_{network_info['destination_ip']}"
                    self._add_node(net_id, node_type="network", metadata=network_info)
                    self._add_edge(process_node_id, net_id, relation="connected", metadata={"timestamp": timestamp})

            # 4. File Extraction
            file_info = event.get("file")
            if file_info and file_info.get("path"):
                file_id = f"file_{file_info['path']}"
                self._add_node(file_id, node_type="file", metadata=file_info)
                self._add_edge(process_node_id, file_id, relation="created_or_modified", metadata={"timestamp": timestamp})

            # 5. DLL Extraction
            if behavior == "LdrLoadDll" or event.get("event_id") == 7:
                dll_path = orig_fields.get("ImageLoaded") or orig_fields.get("TargetFilename")
                if dll_path:
                    dll_id = f"dll_{dll_path}"
                    self._add_node(dll_id, node_type="dll", metadata={"path": dll_path})
                    self._add_edge(process_node_id, dll_id, relation="loaded", metadata={"timestamp": timestamp})
                    
            # 6. Named Pipe Extraction
            if behavior == "CreateNamedPipe" or event.get("event_id") in [17, 18]:
                pipe_name = orig_fields.get("PipeName")
                if pipe_name:
                    pipe_id = f"pipe_{pipe_name}"
                    self._add_node(pipe_id, node_type="named_pipe", metadata={"name": pipe_name})
                    self._add_edge(process_node_id, pipe_id, relation="created", metadata={"timestamp": timestamp})

            # 7. Process Injection / Remote Thread
            if behavior == "CreateRemoteThread" or event.get("event_id") == 8:
                target_pid = orig_fields.get("TargetProcessId")
                target_image = orig_fields.get("TargetImage")
                if target_pid:
                    target_node_id = f"process_{target_pid}"
                    self._add_node(
                        target_node_id, 
                        node_type="process", 
                        metadata={"pid": target_pid, "image": target_image}
                    )
                    self._add_edge(process_node_id, target_node_id, relation="injected", metadata={"timestamp": timestamp})

            # 8. Service Extraction (Event ID 13/14 related to services, or custom parsing)
            if behavior in ["CreateService", "StartService", "PersistenceService"]:
                service_name = orig_fields.get("TargetObject", "").split("\\")[-1]
                if service_name:
                    svc_id = f"service_{service_name}"
                    self._add_node(svc_id, node_type="service", metadata={"name": service_name})
                    self._add_edge(process_node_id, svc_id, relation="configured", metadata={"timestamp": timestamp})
                    
            # 9. Mutex Extraction (if applicable in logs)
            # Extracted manually if original_fields contain mutex data or specific event mapping
            pass

    def export_graph_json(self) -> str:
        """Exports the graph to a JSON string compatible with visualization tools like D3 or Cytoscape."""
        data = nx.node_link_data(self.graph)
        return json.dumps(data, indent=4)

    def visualize_graph(self, output_path: str = "evidence_graph.png") -> None:
        """Draws the graph and saves it to a file. Requires matplotlib."""
        try:
            import matplotlib.pyplot as plt
        except ImportError:
            print("matplotlib is not installed. Cannot visualize graph.")
            return

        plt.figure(figsize=(14, 10))
        # Spring layout helps space out nodes automatically
        pos = nx.spring_layout(self.graph, k=0.5, iterations=50)
        
        # Color map based on node type
        color_map = []
        for node, data in self.graph.nodes(data=True):
            ntype = data.get("type", "unknown")
            if ntype == "process": color_map.append("lightblue")
            elif ntype == "registry": color_map.append("lightgreen")
            elif ntype == "network": color_map.append("salmon")
            elif ntype == "file": color_map.append("yellow")
            elif ntype == "dll": color_map.append("plum")
            elif ntype == "named_pipe": color_map.append("orange")
            elif ntype == "service": color_map.append("gold")
            else: color_map.append("gray")

        nx.draw(self.graph, pos, node_color=color_map, with_labels=False, node_size=400, edge_color="gray", arrows=True)
        
        # Draw labels: show image name for process, path for registry/file, domain for network
        labels = {}
        for node, data in self.graph.nodes(data=True):
            if data.get("type") == "process":
                labels[node] = data.get("image", node).split("\\")[-1] if data.get("image") else node
            elif data.get("type") == "registry":
                labels[node] = data.get("path", node).split("\\")[-1]
            elif data.get("type") == "file" or data.get("type") == "dll":
                labels[node] = data.get("path", node).split("\\")[-1]
            else:
                labels[node] = node.split("_", 1)[-1]
        
        nx.draw_networkx_labels(self.graph, pos, labels, font_size=8)
        
        # Draw edge labels showing the relationship (created, modified, connected, etc.)
        edge_labels = nx.get_edge_attributes(self.graph, 'relation')
        nx.draw_networkx_edge_labels(self.graph, pos, edge_labels=edge_labels, font_size=7)

        plt.title("Evidence Graph")
        plt.axis("off")
        plt.savefig(output_path, bbox_inches="tight", dpi=300)
        plt.close()

    def query_node(self, node_id: str) -> Optional[Dict[str, Any]]:
        """Returns all metadata and connections for a specific node."""
        if not self.graph.has_node(node_id):
            return None
        
        node_data = self.graph.nodes[node_id].copy()
        
        # Get incoming and outgoing edges
        incoming = [{"source": u, "relation": d.get("relation"), "metadata": d} 
                    for u, v, d in self.graph.in_edges(node_id, data=True)]
        outgoing = [{"target": v, "relation": d.get("relation"), "metadata": d} 
                    for u, v, d in self.graph.out_edges(node_id, data=True)]
        
        return {
            "node_id": node_id,
            "metadata": node_data,
            "incoming_connections": incoming,
            "outgoing_connections": outgoing
        }
