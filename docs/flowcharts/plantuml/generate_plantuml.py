from __future__ import annotations

import argparse
import re
import subprocess
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parent
DOT_ROOT = ROOT.parent

TITLE_RE = re.compile(r'graph\s*\[\s*label="([^"]+)"', re.DOTALL)
NODE_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s+\[(.+)\];\s*$')
LABEL_RE = re.compile(r'label="((?:\\.|[^"])*)"')
SHAPE_RE = re.compile(r'shape=([A-Za-z0-9_]+)')


@dataclass(frozen=True)
class Node:
    node_id: str
    label: str
    shape: str
    terminal: bool
    subprocess: bool


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    label: str


def decode_label(value: str) -> str:
    return value.replace(r'\n', '\n').replace(r'\"', '"')


def parse_attributes(value: str) -> tuple[str, str]:
    label_match = LABEL_RE.search(value)
    shape_match = SHAPE_RE.search(value)
    label = decode_label(label_match.group(1)) if label_match else ""
    shape = shape_match.group(1) if shape_match else "box"
    return label, shape


def parse_dot(path: Path) -> tuple[str, OrderedDict[str, Node], list[Edge]]:
    source = path.read_text(encoding="utf-8")
    title_match = TITLE_RE.search(source)
    if not title_match:
        raise ValueError(f"Не найден заголовок в {path.name}")

    nodes: OrderedDict[str, Node] = OrderedDict()
    edges: list[Edge] = []

    for line in source.splitlines():
        if " -> " in line:
            edge_text = line.strip().removesuffix(";")
            attributes = ""
            if " [" in edge_text:
                edge_text, attributes = edge_text.rsplit(" [", 1)
                attributes = attributes.removesuffix("]")
            edge_label, _ = parse_attributes(attributes)
            chain = [
                part.strip().split(":", 1)[0]
                for part in edge_text.split("->")
            ]
            for left, right in zip(chain, chain[1:]):
                edges.append(Edge(left, right, edge_label))
            continue

        node_match = NODE_RE.match(line)
        if not node_match:
            continue
        node_id, attributes = node_match.groups()
        label, shape = parse_attributes(attributes)
        nodes[node_id] = Node(
            node_id=node_id,
            label=label,
            shape=shape,
            terminal='style="rounded"' in attributes,
            subprocess="peripheries=2" in attributes,
        )

    return decode_label(title_match.group(1)), nodes, edges


def action_text(value: str) -> str:
    return value.replace(";", "<U+003B>")


def branch_text(value: str, fallback: str) -> str:
    text = value.replace("\n", " ").strip()
    return text or fallback


def render_node(node: Node) -> list[str]:
    text = action_text(node.label)
    if node.subprocess:
        return [f":{text}; <<procedure>>"]
    if node.shape == "parallelogram":
        return [f":{text}; <<input>>"]
    if node.terminal:
        return [f":**{text}**; <<task>>"]
    return [f":{text};"]


def to_plantuml(title: str, nodes: OrderedDict[str, Node], edges: list[Edge]) -> str:
    outgoing: dict[str, list[Edge]] = {node_id: [] for node_id in nodes}
    for edge in edges:
        outgoing[edge.source].append(edge)

    lines = [
        "@startuml",
        f"title {title}",
        "top to bottom direction",
        "skinparam linetype ortho",
        "skinparam shadowing false",
        "skinparam backgroundColor white",
        "skinparam defaultFontName Arial",
        "skinparam defaultFontSize 12",
        "skinparam ArrowColor black",
        "skinparam ArrowThickness 1.2",
        "skinparam activityBackgroundColor white",
        "skinparam activityBorderColor black",
        "skinparam activityDiamondBackgroundColor white",
        "skinparam activityDiamondBorderColor black",
        "skinparam activityStartColor black",
        "skinparam activityEndColor black",
        "skinparam conditionStyle diamond",
        "skinparam ConditionEndStyle hline",
        "skinparam nodesep 35",
        "skinparam ranksep 45",
        "",
    ]

    for node in nodes.values():
        lines.append(f"label node_{node.node_id}")
        next_edges = outgoing[node.node_id]
        if node.shape == "diamond":
            if len(next_edges) == 2:
                yes, no = next_edges
                lines.extend(
                    [
                        f"if ({action_text(node.label)}) then ({branch_text(yes.label, 'Да')})",
                        f"  goto node_{yes.target}",
                        f"else ({branch_text(no.label, 'Нет')})",
                        f"  goto node_{no.target}",
                        "endif",
                    ]
                )
            else:
                lines.append(f"switch ({action_text(node.label)})")
                for index, edge in enumerate(next_edges, start=1):
                    lines.append(f"case ({branch_text(edge.label, f'Вариант {index}')})")
                    lines.append(f"  goto node_{edge.target}")
                lines.append("endswitch")
        else:
            lines.extend(render_node(node))
            if len(next_edges) == 1:
                lines.append(f"goto node_{next_edges[0].target}")
            elif not next_edges:
                lines.append("stop")
            else:
                raise ValueError(
                    f"У неусловного узла {node.node_id} несколько исходящих связей"
                )
        lines.append("")

    lines.append("@enduml")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Создать PlantUML-версии блок-схем из исходников Graphviz"
    )
    parser.add_argument(
        "--jar",
        type=Path,
        help="Путь к plantuml.jar; если указан, дополнительно создаются SVG и PNG",
    )
    args = parser.parse_args()

    ROOT.mkdir(parents=True, exist_ok=True)
    puml_paths: list[Path] = []
    for dot_path in sorted(DOT_ROOT.glob("[0-9][0-9]*-*.dot")):
        title, nodes, edges = parse_dot(dot_path)
        puml_path = ROOT / f"{dot_path.stem}.puml"
        puml_path.write_text(to_plantuml(title, nodes, edges), encoding="utf-8")
        puml_paths.append(puml_path)

    if args.jar:
        jar = args.jar.resolve()
        if not jar.is_file():
            raise SystemExit(f"PlantUML JAR не найден: {jar}")
        for output_type in ("svg", "png"):
            subprocess.run(
                [
                    "java",
                    "-Djava.awt.headless=true",
                    "-jar",
                    str(jar),
                    "-charset",
                    "UTF-8",
                    f"-t{output_type}",
                    *map(str, puml_paths),
                ],
                check=True,
            )


if __name__ == "__main__":
    main()
