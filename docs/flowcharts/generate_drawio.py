from __future__ import annotations

import math
import re
import shutil
import subprocess
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from xml.etree import ElementTree as ET


ROOT = Path(__file__).resolve().parent
DIAGRAM_NAMES = (
    "08-credential-rotation",
    "09-hardware-token-enrollment",
    "10-enrollment-agent-installation",
    "11a-software-certificate-issuance",
    "11b-software-certificate-status",
    "12-audit-event-recording",
    "13-protected-approval-policy-change",
    "14-token-setup-new-computer",
    "15-hardware-token-lifecycle",
)

SCALE = 82.0
PAGE_MARGIN = 50.0
CONTENT_TOP = 82.0


@dataclass(frozen=True)
class Node:
    node_id: str
    label: str
    shape: str
    rounded: bool


@dataclass(frozen=True)
class NodeRef:
    node_id: str
    port: str | None


@dataclass(frozen=True)
class Edge:
    source: NodeRef
    target: NodeRef
    label: str


@dataclass(frozen=True)
class PositionedNode:
    x: float
    y: float
    width: float
    height: float


def decode_dot_text(value: str) -> str:
    return value.replace(r"\n", "\n").replace(r"\"", '"').replace(r"\\", "\\")


def extract_quoted_attribute(attributes: str, name: str) -> str | None:
    match = re.search(rf"\b{name}=\"((?:\\.|[^\"])*)\"", attributes)
    return decode_dot_text(match.group(1)) if match else None


def parse_node_ref(value: str) -> NodeRef:
    token = value.strip().rstrip(";")
    node_id, separator, port = token.partition(":")
    return NodeRef(node_id=node_id, port=port if separator else None)


def parse_dot(path: Path) -> tuple[str, dict[str, Node], list[Edge]]:
    source = path.read_text(encoding="utf-8")
    graph_section = re.search(r"graph\s*\[(.*?)\];", source, re.DOTALL)
    if not graph_section:
        raise ValueError(f"Не найдены параметры графа: {path}")
    title = extract_quoted_attribute(graph_section.group(1), "label")
    if not title:
        raise ValueError(f"Не найден заголовок схемы: {path}")

    nodes: dict[str, Node] = {}
    edges: list[Edge] = []
    for raw_line in source.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if "->" in line:
            chain_text, _, attributes = line.partition("[")
            refs = [parse_node_ref(part) for part in chain_text.rstrip(";").split("->")]
            edge_label = (
                extract_quoted_attribute(attributes, "xlabel")
                or extract_quoted_attribute(attributes, "label")
                or ""
            )
            for index, (source_ref, target_ref) in enumerate(zip(refs, refs[1:])):
                label = edge_label if index == len(refs) - 2 else ""
                edges.append(Edge(source_ref, target_ref, label))
            continue

        node_match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\[(.*)\];$", line)
        if not node_match:
            continue
        node_id, attributes = node_match.groups()
        if node_id in {"graph", "node", "edge"}:
            continue
        label = extract_quoted_attribute(attributes, "label")
        if label is None:
            continue
        shape_match = re.search(r"\bshape=([A-Za-z_][A-Za-z0-9_]*)", attributes)
        shape = shape_match.group(1) if shape_match else "box"
        nodes[node_id] = Node(
            node_id=node_id,
            label=label.strip(" |"),
            shape=shape,
            rounded='style="rounded"' in attributes,
        )

    missing = {
        ref.node_id
        for edge in edges
        for ref in (edge.source, edge.target)
        if ref.node_id not in nodes
    }
    if missing:
        raise ValueError(f"Связи ссылаются на неизвестные узлы {sorted(missing)}: {path}")
    return title, nodes, edges


def graphviz_layout(
    dot: str, path: Path
) -> tuple[float, float, dict[str, PositionedNode], dict[tuple[str, str], deque[list[tuple[float, float]]]]]:
    completed = subprocess.run(
        [dot, "-Tplain", str(path)],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    graph_width = 0.0
    graph_height = 0.0
    positions: dict[str, PositionedNode] = {}
    routes: dict[tuple[str, str], deque[list[tuple[float, float]]]] = defaultdict(deque)

    for line in completed.stdout.splitlines():
        if line.startswith("graph "):
            parts = line.split()
            graph_width = float(parts[2])
            graph_height = float(parts[3])
        elif line.startswith("node "):
            match = re.match(
                r"^node\s+(\S+)\s+([0-9.]+)\s+([0-9.]+)\s+"
                r"([0-9.]+)\s+([0-9.]+)\s+",
                line,
            )
            if not match:
                raise ValueError(f"Не удалось разобрать положение узла: {line}")
            node_id, center_x, center_y, width, height = match.groups()
            cx = float(center_x)
            cy = float(center_y)
            node_width = float(width)
            node_height = float(height)
            positions[node_id] = PositionedNode(
                x=(cx - node_width / 2) * SCALE + PAGE_MARGIN,
                y=(graph_height - cy - node_height / 2) * SCALE + CONTENT_TOP,
                width=node_width * SCALE,
                height=node_height * SCALE,
            )
        elif line.startswith("edge "):
            parts = line.split()
            source_id = parts[1]
            target_id = parts[2]
            point_count = int(parts[3])
            coordinates = parts[4 : 4 + point_count * 2]
            points = []
            for index in range(0, len(coordinates), 2):
                x = float(coordinates[index]) * SCALE + PAGE_MARGIN
                y = (graph_height - float(coordinates[index + 1])) * SCALE + CONTENT_TOP
                points.append((x, y))
            routes[(source_id, target_id)].append(points)

    if not graph_width or not graph_height or len(positions) == 0:
        raise ValueError(f"Graphviz вернул неполную компоновку: {path}")
    return graph_width, graph_height, positions, routes


def node_style(node: Node) -> str:
    common = (
        "whiteSpace=wrap;html=1;align=center;verticalAlign=middle;"
        "fontFamily=Arial;fontSize=11;fontColor=#000000;"
        "fillColor=#FFFFFF;strokeColor=#000000;strokeWidth=1.25;"
        "shadow=0;glass=0;"
    )
    if node.shape == "point":
        return "shape=ellipse;opacity=0;fillOpacity=0;strokeOpacity=0;"
    if node.shape == "diamond":
        return common + "rhombus;perimeter=rhombusPerimeter;rounded=0;"
    if node.shape == "parallelogram":
        return common + "shape=parallelogram;perimeter=parallelogramPerimeter;fixedSize=1;"
    if node.shape == "record":
        return common + "shape=process;rounded=0;"
    if node.rounded:
        return common + "rounded=1;arcSize=50;"
    return common + "rounded=0;"


def port_style(edge: Edge) -> str:
    styles: list[str] = []
    source_ports = {
        "n": (0.5, 0),
        "e": (1, 0.5),
        "s": (0.5, 1),
        "w": (0, 0.5),
    }
    target_ports = source_ports
    if edge.source.port in source_ports:
        x, y = source_ports[edge.source.port]
        styles.append(f"exitX={x};exitY={y};exitDx=0;exitDy=0;")
    if edge.target.port in target_ports:
        x, y = target_ports[edge.target.port]
        styles.append(f"entryX={x};entryY={y};entryDx=0;entryDy=0;")
    return "".join(styles)


def add_geometry(parent: ET.Element, positioned: PositionedNode) -> None:
    ET.SubElement(
        parent,
        "mxGeometry",
        {
            "x": f"{positioned.x:.2f}",
            "y": f"{positioned.y:.2f}",
            "width": f"{positioned.width:.2f}",
            "height": f"{positioned.height:.2f}",
            "as": "geometry",
        },
    )


def normalized_position(node: Node, positioned: PositionedNode) -> PositionedNode:
    if node.shape != "diamond" or positioned.height >= 90:
        return positioned
    height = 90.0
    return PositionedNode(
        x=positioned.x,
        y=positioned.y - (height - positioned.height) / 2,
        width=positioned.width,
        height=height,
    )


def branch_label_position(
    edge: Edge,
    nodes: dict[str, Node],
    positions: dict[str, PositionedNode],
) -> PositionedNode:
    source = normalized_position(
        nodes[edge.source.node_id],
        positions[edge.source.node_id],
    )
    width = max(36.0, min(112.0, len(edge.label) * 6.0 + 12.0))
    height = 20.0
    port = edge.source.port
    if port == "s":
        return PositionedNode(
            x=source.x + source.width / 2 - width - 5,
            y=source.y + source.height + 2,
            width=width,
            height=height,
        )
    if port == "e":
        return PositionedNode(
            x=source.x + source.width + 4,
            y=source.y + source.height / 2 + 3,
            width=width,
            height=height,
        )
    if port == "w":
        return PositionedNode(
            x=source.x - width - 4,
            y=source.y + source.height / 2 + 3,
            width=width,
            height=height,
        )
    return PositionedNode(
        x=source.x + source.width / 2 - width - 5,
        y=source.y - height - 2,
        width=width,
        height=height,
    )


def create_drawio(
    name: str,
    title: str,
    nodes: dict[str, Node],
    edges: list[Edge],
    graph_width: float,
    graph_height: float,
    positions: dict[str, PositionedNode],
    routes: dict[tuple[str, str], deque[list[tuple[float, float]]]],
) -> ET.ElementTree:
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    page_width = math.ceil(graph_width * SCALE + PAGE_MARGIN * 2)
    page_height = math.ceil(graph_height * SCALE + CONTENT_TOP + PAGE_MARGIN)
    mxfile = ET.Element(
        "mxfile",
        {
            "host": "Visual Studio Code",
            "modified": now,
            "agent": "Codex; diagrams.net compatible",
            "version": "26.0.16",
            "type": "device",
            "compressed": "false",
        },
    )
    diagram = ET.SubElement(mxfile, "diagram", {"id": name, "name": "Страница 1"})
    model = ET.SubElement(
        diagram,
        "mxGraphModel",
        {
            "dx": "1200",
            "dy": "800",
            "grid": "1",
            "gridSize": "10",
            "guides": "1",
            "tooltips": "1",
            "connect": "1",
            "arrows": "1",
            "fold": "1",
            "page": "1",
            "pageScale": "1",
            "pageWidth": str(page_width),
            "pageHeight": str(page_height),
            "math": "0",
            "shadow": "0",
        },
    )
    root = ET.SubElement(model, "root")
    ET.SubElement(root, "mxCell", {"id": "0"})
    ET.SubElement(root, "mxCell", {"id": "1", "parent": "0"})

    title_cell = ET.SubElement(
        root,
        "mxCell",
        {
            "id": "title",
            "value": title,
            "style": (
                "text;html=1;strokeColor=none;fillColor=none;align=center;"
                "verticalAlign=middle;whiteSpace=wrap;rounded=0;"
                "fontFamily=Arial;fontSize=17;fontStyle=1;fontColor=#000000;"
            ),
            "vertex": "1",
            "parent": "1",
        },
    )
    add_geometry(
        title_cell,
        PositionedNode(PAGE_MARGIN, 16, graph_width * SCALE, 42),
    )

    for node_id, node in nodes.items():
        cell = ET.SubElement(
            root,
            "mxCell",
            {
                "id": f"node-{node_id}",
                "value": node.label.replace("\n", "<br>"),
                "style": node_style(node),
                "vertex": "1",
                "parent": "1",
            },
        )
        add_geometry(cell, normalized_position(node, positions[node_id]))

    branch_label_style = (
        "text;html=1;strokeColor=none;fillColor=none;align=center;"
        "verticalAlign=middle;whiteSpace=wrap;rounded=0;"
        "fontFamily=Arial;fontSize=10;fontColor=#000000;"
    )
    for index, edge in enumerate(edges, start=1):
        if not edge.label:
            continue
        label_cell = ET.SubElement(
            root,
            "mxCell",
            {
                "id": f"branch-label-{index:03d}",
                "value": edge.label,
                "style": branch_label_style,
                "vertex": "1",
                "parent": "1",
            },
        )
        add_geometry(label_cell, branch_label_position(edge, nodes, positions))

    edge_style = (
        "edgeStyle=orthogonalEdgeStyle;orthogonalLoop=1;jettySize=auto;"
        "html=1;rounded=0;strokeColor=#000000;strokeWidth=1.25;"
        "endArrow=block;endFill=1;endSize=7;"
    )
    for index, edge in enumerate(edges, start=1):
        cell = ET.SubElement(
            root,
            "mxCell",
            {
                "id": f"edge-{index:03d}",
                "value": "",
                "style": edge_style + port_style(edge),
                "edge": "1",
                "parent": "1",
                "source": f"node-{edge.source.node_id}",
                "target": f"node-{edge.target.node_id}",
            },
        )
        geometry = ET.SubElement(cell, "mxGeometry", {"relative": "1", "as": "geometry"})
        route_queue = routes.get((edge.source.node_id, edge.target.node_id))
        if route_queue:
            points = route_queue.popleft()
            if len(points) > 2:
                array = ET.SubElement(geometry, "Array", {"as": "points"})
                for x, y in points[1:-1]:
                    ET.SubElement(
                        array,
                        "mxPoint",
                        {"x": f"{x:.2f}", "y": f"{y:.2f}"},
                    )

    return ET.ElementTree(mxfile)


def validate_diagram(
    path: Path,
    expected_nodes: int,
    expected_edges: int,
    expected_branch_labels: int,
) -> None:
    tree = ET.parse(path)
    root = tree.getroot()
    if root.tag != "mxfile" or root.get("compressed") != "false":
        raise ValueError(f"Некорректный корневой элемент draw.io: {path}")
    vertices = root.findall(".//mxCell[@vertex='1']")
    edges = root.findall(".//mxCell[@edge='1']")
    expected_vertices = expected_nodes + expected_branch_labels + 1
    if len(vertices) != expected_vertices:
        raise ValueError(f"Потеряны элементы в {path}: {len(vertices)}/{expected_vertices}")
    if len(edges) != expected_edges:
        raise ValueError(f"Потеряны связи в {path}: {len(edges)}/{expected_edges}")
    for cell in edges:
        if not cell.get("source") or not cell.get("target"):
            raise ValueError(f"Неполная связь {cell.get('id')} в {path}")
        if cell.get("value"):
            raise ValueError(f"Подпись не отделена от связи {cell.get('id')} в {path}")
    branch_labels = root.findall(".//mxCell[@vertex='1'][@id]")
    branch_labels = [
        cell for cell in branch_labels if cell.get("id", "").startswith("branch-label-")
    ]
    if len(branch_labels) != expected_branch_labels:
        raise ValueError(
            f"Потеряны отдельные подписи ветвей в {path}: "
            f"{len(branch_labels)}/{expected_branch_labels}"
        )
    serialized = path.read_text(encoding="utf-8")
    if "&amp;lt;br&amp;gt;" in serialized:
        raise ValueError(f"Переносы строк закодированы дважды: {path}")


def validate_semantics(path: Path, nodes: dict[str, Node], edges: list[Edge]) -> None:
    outgoing: dict[str, list[Edge]] = defaultdict(list)
    incoming: dict[str, list[Edge]] = defaultdict(list)
    for edge in edges:
        outgoing[edge.source.node_id].append(edge)
        incoming[edge.target.node_id].append(edge)

    for node in nodes.values():
        if node.shape != "point" and not node.label.strip():
            raise ValueError(f"Пустая подпись узла {node.node_id}: {path}")
        if node.shape == "diamond":
            branches = outgoing[node.node_id]
            if len(branches) < 2:
                raise ValueError(f"У решения {node.node_id} меньше двух выходов: {path}")
            if any(not edge.label.strip() for edge in branches):
                raise ValueError(f"У решения {node.node_id} есть неподписанный выход: {path}")
        if node.node_id != "start" and not incoming[node.node_id]:
            raise ValueError(f"Недостижимый узел {node.node_id}: {path}")
        if node.node_id != "stop" and not outgoing[node.node_id]:
            raise ValueError(f"Узел без выхода {node.node_id}: {path}")


def main() -> None:
    dot = shutil.which("dot")
    if not dot:
        raise SystemExit("Graphviz dot не найден")

    for name in DIAGRAM_NAMES:
        dot_path = ROOT / f"{name}.dot"
        drawio_path = ROOT / f"{name}.drawio"
        title, nodes, edges = parse_dot(dot_path)
        validate_semantics(dot_path, nodes, edges)
        graph_width, graph_height, positions, routes = graphviz_layout(dot, dot_path)
        tree = create_drawio(
            name,
            title,
            nodes,
            edges,
            graph_width,
            graph_height,
            positions,
            routes,
        )
        ET.indent(tree, space="  ")
        tree.write(drawio_path, encoding="utf-8", xml_declaration=True)
        validate_diagram(
            drawio_path,
            len(nodes),
            len(edges),
            sum(1 for edge in edges if edge.label),
        )
        print(f"{drawio_path.name}: {len(nodes)} узлов, {len(edges)} связей")


if __name__ == "__main__":
    main()
