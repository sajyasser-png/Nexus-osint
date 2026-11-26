import React, { useMemo, useRef, useState } from 'react';
import {
  Network,
  Plus,
  Trash2,
  Link as LinkIcon,
  User,
  Globe,
  Mail,
  Wallet,
  Server,
  Cpu,
  ShieldAlert,
  LayoutGrid,
  Share2,
  RotateCcw,
  ZoomIn,
  ZoomOut,
  Move,
} from 'lucide-react';
import { GraphNode, GraphEdge } from '../types/osint';
import { ConfirmDialogModal } from './ConfirmDialogModal';

interface NetworkGraphModuleProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  onAddNode: (node: GraphNode) => void;
  onAddEdge: (edge: GraphEdge) => void;
  onClearGraph: () => void;
  lang: 'ar' | 'en';
}

interface NodePosition {
  x: number;
  y: number;
}

const CANVAS_WIDTH = 960;
const CANVAS_HEIGHT = 600;

function getNodeAccent(node: GraphNode): {
  stroke: string;
  fill: string;
  badgeText: string;
  dot: string;
} {
  if (node.riskLevel === 'HIGH') {
    return {
      stroke: 'var(--color-rose-500)',
      fill: 'var(--color-slate-900)',
      badgeText: 'var(--color-rose-300)',
      dot: 'var(--color-rose-500)',
    };
  }
  if (node.riskLevel === 'MEDIUM') {
    return {
      stroke: 'var(--color-amber-500)',
      fill: 'var(--color-slate-900)',
      badgeText: 'var(--color-amber-300)',
      dot: 'var(--color-amber-500)',
    };
  }
  switch (node.type) {
    case 'IP':
      return {
        stroke: 'var(--color-accent-500)',
        fill: 'var(--color-slate-900)',
        badgeText: 'var(--color-accent-300)',
        dot: 'var(--color-accent-500)',
      };
    case 'SERVICE':
      return {
        stroke: 'var(--color-cyan-500)',
        fill: 'var(--color-slate-900)',
        badgeText: 'var(--color-cyan-300)',
        dot: 'var(--color-cyan-500)',
      };
    case 'DEVICE':
      return {
        stroke: 'var(--color-violet-500)',
        fill: 'var(--color-slate-900)',
        badgeText: 'var(--color-violet-300)',
        dot: 'var(--color-violet-500)',
      };
    case 'CVE':
      return {
        stroke: 'var(--color-rose-500)',
        fill: 'var(--color-slate-900)',
        badgeText: 'var(--color-rose-300)',
        dot: 'var(--color-rose-500)',
      };
    case 'DOMAIN':
      return {
        stroke: 'var(--color-indigo-500)',
        fill: 'var(--color-slate-900)',
        badgeText: 'var(--color-indigo-300)',
        dot: 'var(--color-indigo-500)',
      };
    case 'EMAIL':
      return {
        stroke: 'var(--color-amber-500)',
        fill: 'var(--color-slate-900)',
        badgeText: 'var(--color-amber-300)',
        dot: 'var(--color-amber-500)',
      };
    case 'WALLET':
      return {
        stroke: 'var(--color-purple-400)',
        fill: 'var(--color-slate-900)',
        badgeText: 'var(--color-purple-300)',
        dot: 'var(--color-purple-400)',
      };
    default:
      return {
        stroke: 'var(--color-sky-400)',
        fill: 'var(--color-slate-900)',
        badgeText: 'var(--color-sky-300)',
        dot: 'var(--color-sky-400)',
      };
  }
}

function computeDeterministicPositions(
  nodes: GraphNode[],
  edges: GraphEdge[],
  existing: Record<string, NodePosition>,
): Record<string, NodePosition> {
  const result: Record<string, NodePosition> = {};
  if (nodes.length === 0) return result;

  const degree = new Map<string, number>();
  nodes.forEach((n) => degree.set(n.id, 0));
  edges.forEach((e) => {
    degree.set(e.source, (degree.get(e.source) || 0) + 1);
    degree.set(e.target, (degree.get(e.target) || 0) + 1);
  });

  // Keep existing dragged positions for known nodes, assign radial coordinates for new ones
  const sortedByCentrality = [...nodes].sort((a, b) => {
    const scoreA = (degree.get(a.id) || 0) + (a.type === 'IP' || a.type === 'TARGET' ? 5 : 0);
    const scoreB = (degree.get(b.id) || 0) + (b.type === 'IP' || b.type === 'TARGET' ? 5 : 0);
    return scoreB - scoreA;
  });

  const cx = CANVAS_WIDTH / 2;
  const cy = CANVAS_HEIGHT / 2;

  const roots = sortedByCentrality.filter(
    (n) => (degree.get(n.id) || 0) >= 3 || n.type === 'IP' || n.type === 'TARGET',
  );
  const rootIds = new Set((roots.length > 0 ? roots.slice(0, 3) : sortedByCentrality.slice(0, 1)).map((n) => n.id));
  const rootNodes = sortedByCentrality.filter((n) => rootIds.has(n.id));
  const satelliteNodes = sortedByCentrality.filter((n) => !rootIds.has(n.id));

  rootNodes.forEach((node, idx) => {
    if (existing[node.id]) {
      result[node.id] = existing[node.id];
      return;
    }
    if (rootNodes.length === 1) {
      result[node.id] = { x: cx, y: cy };
    } else {
      const angle = (idx / rootNodes.length) * Math.PI * 2 - Math.PI / 2;
      result[node.id] = {
        x: cx + Math.cos(angle) * 110,
        y: cy + Math.sin(angle) * 85,
      };
    }
  });

  // Group satellites into inner ring (domains/devices/handles) and outer ring (services/cves/links)
  const innerSatellites = satelliteNodes.filter(
    (n) => n.type === 'DOMAIN' || n.type === 'DEVICE' || n.type === 'HANDLE' || n.type === 'EMAIL',
  );
  const outerSatellites = satelliteNodes.filter(
    (n) => n.type !== 'DOMAIN' && n.type !== 'DEVICE' && n.type !== 'HANDLE' && n.type !== 'EMAIL',
  );

  const placeRing = (ringNodes: GraphNode[], rx: number, ry: number, phaseOffset: number) => {
    const count = Math.max(1, ringNodes.length);
    ringNodes.forEach((node, idx) => {
      if (existing[node.id]) {
        result[node.id] = existing[node.id];
        return;
      }
      const angle = (idx / count) * Math.PI * 2 + phaseOffset;
      result[node.id] = {
        x: Math.max(88, Math.min(CANVAS_WIDTH - 88, cx + Math.cos(angle) * rx)),
        y: Math.max(58, Math.min(CANVAS_HEIGHT - 58, cy + Math.sin(angle) * ry)),
      };
    });
  };

  if (outerSatellites.length === 0) {
    placeRing(innerSatellites, 260, 185, -Math.PI / 2);
  } else if (innerSatellites.length === 0) {
    placeRing(outerSatellites, 275, 195, -Math.PI / 2);
  } else {
    placeRing(innerSatellites, 185, 130, -Math.PI / 3);
    placeRing(outerSatellites, 345, 225, -Math.PI / 2);
  }

  return result;
}

export const NetworkGraphModule: React.FC<NetworkGraphModuleProps> = ({
  nodes,
  edges,
  onAddNode,
  onAddEdge,
  onClearGraph,
  lang,
}) => {
  const isAr = lang === 'ar';
  const [viewMode, setViewMode] = useState<'graph' | 'cards'>('graph');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [manualPositions, setManualPositions] = useState<Record<string, NodePosition>>({});
  const [zoom, setZoom] = useState(1);
  const [draggingId, setDraggingId] = useState<string | null>(null);
  const [confirmClearGraph, setConfirmClearGraph] = useState(false);

  const svgRef = useRef<SVGSVGElement | null>(null);
  const dragOffsetRef = useRef<{ dx: number; dy: number }>({ dx: 0, dy: 0 });
  const didDragMoveRef = useRef(false);

  // Form State for Adding Custom Node
  const [newLabel, setNewLabel] = useState('');
  const [newType, setNewType] = useState<GraphNode['type']>('HANDLE');
  const [newRisk, setNewRisk] = useState<'LOW' | 'MEDIUM' | 'HIGH'>('LOW');
  const [newNotes, setNewNotes] = useState('');

  // Form State for Edge Creation
  const [sourceId, setSourceId] = useState('');
  const [targetId, setTargetId] = useState('');
  const [relationText, setRelationText] = useState(isAr ? 'يرتبط بـ' : 'Linked to');

  const positions = useMemo(
    () => computeDeterministicPositions(nodes, edges, manualPositions),
    [nodes, edges, manualPositions],
  );

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === selectedNodeId) || null,
    [nodes, selectedNodeId],
  );

  const selectedNodeEdges = useMemo(() => {
    if (!selectedNode) return [];
    return edges.filter((e) => e.source === selectedNode.id || e.target === selectedNode.id);
  }, [edges, selectedNode]);

  const getNodeIcon = (type: GraphNode['type']) => {
    switch (type) {
      case 'TARGET':
      case 'HANDLE':
        return <User className="w-3.5 h-3.5 text-emerald-400 shrink-0" />;
      case 'LINK':
        return <LinkIcon className="w-3.5 h-3.5 text-cyan-400 shrink-0" />;
      case 'DOMAIN':
      case 'IP':
        return <Globe className="w-3.5 h-3.5 text-indigo-400 shrink-0" />;
      case 'SERVICE':
        return <Server className="w-3.5 h-3.5 text-cyan-400 shrink-0" />;
      case 'DEVICE':
        return <Cpu className="w-3.5 h-3.5 text-violet-400 shrink-0" />;
      case 'CVE':
        return <ShieldAlert className="w-3.5 h-3.5 text-rose-400 shrink-0" />;
      case 'EMAIL':
        return <Mail className="w-3.5 h-3.5 text-amber-400 shrink-0" />;
      case 'WALLET':
        return <Wallet className="w-3.5 h-3.5 text-purple-400 shrink-0" />;
      default:
        return <Network className="w-3.5 h-3.5 text-slate-400 shrink-0" />;
    }
  };

  const toCanvasCoords = (clientX: number, clientY: number): NodePosition | null => {
    const svg = svgRef.current;
    if (!svg) return null;
    const rect = svg.getBoundingClientRect();
    if (!rect.width || !rect.height) return null;
    const vbWidth = CANVAS_WIDTH / zoom;
    const vbHeight = CANVAS_HEIGHT / zoom;
    const vbX = (CANVAS_WIDTH - vbWidth) / 2;
    const vbY = (CANVAS_HEIGHT - vbHeight) / 2;
    return {
      x: vbX + ((clientX - rect.left) / rect.width) * vbWidth,
      y: vbY + ((clientY - rect.top) / rect.height) * vbHeight,
    };
  };

  const handleNodePointerDown = (e: React.PointerEvent<SVGGElement>, nodeId: string) => {
    e.stopPropagation();
    const pt = toCanvasCoords(e.clientX, e.clientY);
    const pos = positions[nodeId];
    if (pt && pos) {
      dragOffsetRef.current = { dx: pos.x - pt.x, dy: pos.y - pt.y };
    } else {
      dragOffsetRef.current = { dx: 0, dy: 0 };
    }
    didDragMoveRef.current = false;
    setDraggingId(nodeId);
    e.currentTarget.setPointerCapture?.(e.pointerId);
  };

  const handleCanvasPointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (!draggingId) return;
    const pt = toCanvasCoords(e.clientX, e.clientY);
    if (!pt) return;
    didDragMoveRef.current = true;
    const nextX = Math.max(76, Math.min(CANVAS_WIDTH - 76, pt.x + dragOffsetRef.current.dx));
    const nextY = Math.max(40, Math.min(CANVAS_HEIGHT - 40, pt.y + dragOffsetRef.current.dy));
    setManualPositions((prev) => ({
      ...prev,
      [draggingId]: { x: nextX, y: nextY },
    }));
  };

  const handleCanvasPointerUp = () => {
    if (draggingId) {
      if (!didDragMoveRef.current) {
        setSelectedNodeId(draggingId);
      }
      setDraggingId(null);
    }
  };

  const handleResetLayout = () => {
    setManualPositions({});
    setZoom(1);
  };

  const handleCreateNode = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newLabel.trim()) return;

    const node: GraphNode = {
      id: 'node_' + Date.now(),
      label: newLabel.trim(),
      type: newType,
      riskLevel: newRisk,
      notes: newNotes.trim() || undefined,
    };

    onAddNode(node);
    setSelectedNodeId(node.id);
    setNewLabel('');
    setNewNotes('');
  };

  const handleCreateEdge = (e: React.FormEvent) => {
    e.preventDefault();
    if (!sourceId || !targetId || sourceId === targetId) return;

    const edge: GraphEdge = {
      id: 'edge_' + Date.now(),
      source: sourceId,
      target: targetId,
      relation: relationText.trim() || (isAr ? 'ارتباط رقمي' : 'Connected'),
    };

    onAddEdge(edge);
  };

  const vbWidth = CANVAS_WIDTH / zoom;
  const vbHeight = CANVAS_HEIGHT / zoom;
  const vbX = (CANVAS_WIDTH - vbWidth) / 2;
  const vbY = (CANVAS_HEIGHT - vbHeight) / 2;

  return (
    <div className="h-full min-h-0 flex flex-col overflow-hidden bg-slate-950">
      {/* Slim Top Toolbar */}
      <div className="shrink-0 h-11 px-4 border-b border-slate-800/80 flex items-center justify-between gap-3 bg-slate-950">
        <div className="flex items-center gap-2 text-xs min-w-0">
          <Network className="w-3.5 h-3.5 text-indigo-400 shrink-0" />
          <span className="font-medium text-slate-200 truncate">
            {isAr ? 'الشبكة التفاعلية للعلاقات والبنية التحتية' : 'Interactive Entity & Infrastructure Graph'}
          </span>
          <span className="text-slate-700 hidden sm:inline">·</span>
          <span className="text-[11px] font-mono text-slate-400 tabular-nums whitespace-nowrap hidden sm:inline">
            {nodes.length} {isAr ? 'عقدة' : 'nodes'}
          </span>
          <span className="text-slate-700 hidden sm:inline">·</span>
          <span className="text-[11px] font-mono text-slate-400 tabular-nums whitespace-nowrap hidden sm:inline">
            {edges.length} {isAr ? 'علاقة' : 'edges'}
          </span>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {/* Segmented View Toggle */}
          <div className="inline-flex items-center p-0.5 rounded-lg bg-slate-900 border border-slate-800">
            <button
              type="button"
              onClick={() => setViewMode('graph')}
              className={`h-6 px-2.5 rounded-md text-[11px] font-medium inline-flex items-center gap-1 whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                viewMode === 'graph'
                  ? 'bg-accent-500 text-[var(--ui-accent-fg)] font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Share2 className="w-3 h-3" />
              <span>{isAr ? 'شبكة تفاعلية' : 'Interactive'}</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('cards')}
              className={`h-6 px-2.5 rounded-md text-[11px] font-medium inline-flex items-center gap-1 whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                viewMode === 'cards'
                  ? 'bg-accent-500 text-[var(--ui-accent-fg)] font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <LayoutGrid className="w-3 h-3" />
              <span>{isAr ? 'قائمة العقد' : 'Cards'}</span>
            </button>
          </div>

          {viewMode === 'graph' && nodes.length > 0 && (
            <div className="hidden md:inline-flex items-center gap-1">
              <button
                type="button"
                onClick={() => setZoom((z) => Math.max(0.65, Number((z - 0.15).toFixed(2))))}
                title={isAr ? 'تصغير' : 'Zoom out'}
                className="h-7 w-7 rounded-lg border border-slate-800 bg-slate-900/70 text-slate-400 hover:text-slate-200 inline-flex items-center justify-center cursor-pointer"
              >
                <ZoomOut className="w-3.5 h-3.5" />
              </button>
              <span className="text-[11px] font-mono tabular-nums text-slate-400 w-10 text-center">
                {Math.round(zoom * 100)}%
              </span>
              <button
                type="button"
                onClick={() => setZoom((z) => Math.min(1.8, Number((z + 0.15).toFixed(2))))}
                title={isAr ? 'تكبير' : 'Zoom in'}
                className="h-7 w-7 rounded-lg border border-slate-800 bg-slate-900/70 text-slate-400 hover:text-slate-200 inline-flex items-center justify-center cursor-pointer"
              >
                <ZoomIn className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={handleResetLayout}
                title={isAr ? 'إعادة ترتيب العقد' : 'Reset layout'}
                className="h-7 px-2 rounded-lg border border-slate-800 bg-slate-900/70 text-[11px] text-slate-400 hover:text-emerald-300 inline-flex items-center gap-1 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RotateCcw className="w-3 h-3" />
                <span>{isAr ? 'إعادة ترتيب' : 'Reset'}</span>
              </button>
            </div>
          )}

          <button
            type="button"
            onClick={() => setConfirmClearGraph(true)}
            disabled={nodes.length === 0 && edges.length === 0}
            className="h-7 px-2.5 text-[11px] font-medium text-slate-400 hover:text-rose-400 hover:bg-slate-900 rounded-lg border border-slate-800 inline-flex items-center gap-1 whitespace-nowrap shrink-0 transition-colors cursor-pointer disabled:opacity-40"
          >
            <Trash2 className="w-3 h-3" />
            <span>{isAr ? 'مسح الخريطة' : 'Clear'}</span>
          </button>
        </div>
      </div>

      {/* Main Split Workspace */}
      <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-12 overflow-hidden">
        {/* Main Interactive Graph / Cards Workspace */}
        <div className="lg:col-span-8 min-h-0 overflow-y-auto p-4 relative flex flex-col">
          <div className="flex-1 bg-slate-900/30 border border-slate-800/80 rounded-xl relative flex flex-col justify-between overflow-hidden min-h-[380px]">
            <div className="absolute inset-0 bg-[radial-gradient(var(--ui-grid-dot)_1px,transparent_1px)] [background-size:24px_24px] pointer-events-none opacity-45" />

            {nodes.length === 0 ? (
              <div className="relative z-10 flex-1 flex flex-col items-center justify-center text-center p-6">
                <div className="w-10 h-10 rounded-xl bg-accent-500/10 border border-accent-500/25 flex items-center justify-center text-accent-400 mb-3">
                  <Network className="w-5 h-5" />
                </div>
                <div className="text-sm font-semibold text-slate-300">
                  {isAr ? 'الخريطة فارغة حالياً' : 'No entities mapped yet'}
                </div>
                <p className="text-xs text-slate-500 max-w-sm mt-1">
                  {isAr
                    ? 'تُضاف العقد تلقائياً عند فحص IP أو Shodan أو تتبع الروابط، أو يمكنك إضافتها يدوياً من اللوحة الجانبية.'
                    : 'Run IP / Shodan queries or link traces to populate entities automatically, or add nodes from the side panel.'}
                </p>
              </div>
            ) : viewMode === 'graph' ? (
              <div className="relative z-10 flex-1 flex flex-col min-h-[420px]">
                <div className="px-3.5 py-2 border-b border-slate-800/70 flex items-center justify-between gap-2 text-[11px] text-slate-400 bg-slate-950/50">
                  <span className="inline-flex items-center gap-1.5">
                    <Move className="w-3 h-3 text-accent-400" />
                    <span>
                      {isAr
                        ? 'اسحب أي عقدة لإعادة التموضع · انقر على أي عقدة لفحص ارتباطاتها'
                        : 'Drag any node to reposition · Click a node to inspect connections'}
                    </span>
                  </span>
                  <span className="font-mono text-slate-500 hidden sm:inline">
                    IP · DEVICE · SERVICE · DOMAIN · CVE
                  </span>
                </div>

                <svg
                  ref={svgRef}
                  viewBox={`${vbX} ${vbY} ${vbWidth} ${vbHeight}`}
                  onPointerMove={handleCanvasPointerMove}
                  onPointerUp={handleCanvasPointerUp}
                  onPointerLeave={handleCanvasPointerUp}
                  onClick={() => setSelectedNodeId(null)}
                  className="w-full flex-1 select-none touch-none min-h-[380px]"
                  style={{ direction: 'ltr' }}
                >
                  <defs>
                    <marker
                      id="graph-arrow"
                      viewBox="0 0 10 10"
                      refX="9"
                      refY="5"
                      markerWidth="6"
                      markerHeight="6"
                      orient="auto-start-reverse"
                    >
                      <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="var(--color-slate-500)" />
                    </marker>
                    <marker
                      id="graph-arrow-active"
                      viewBox="0 0 10 10"
                      refX="9"
                      refY="5"
                      markerWidth="6"
                      markerHeight="6"
                      orient="auto-start-reverse"
                    >
                      <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="var(--color-accent-500)" />
                    </marker>
                  </defs>

                  {/* Edges */}
                  {edges.map((edge) => {
                    const src = positions[edge.source];
                    const tgt = positions[edge.target];
                    if (!src || !tgt) return null;

                    const isHighlighted =
                      selectedNodeId !== null &&
                      (edge.source === selectedNodeId || edge.target === selectedNodeId);
                    const isDimmed = selectedNodeId !== null && !isHighlighted;

                    const dx = tgt.x - src.x;
                    const dy = tgt.y - src.y;
                    const dist = Math.hypot(dx, dy) || 1;
                    const startPad = 42;
                    const endPad = 46;
                    const x1 = dist > startPad + endPad ? src.x + (dx / dist) * startPad : src.x;
                    const y1 = dist > startPad + endPad ? src.y + (dy / dist) * startPad : src.y;
                    const x2 = dist > startPad + endPad ? tgt.x - (dx / dist) * endPad : tgt.x;
                    const y2 = dist > startPad + endPad ? tgt.y - (dy / dist) * endPad : tgt.y;
                    const midX = (x1 + x2) / 2;
                    const midY = (y1 + y2) / 2;

                    return (
                      <g key={edge.id} opacity={isDimmed ? 0.22 : 1}>
                        <line
                          x1={x1}
                          y1={y1}
                          x2={x2}
                          y2={y2}
                          stroke={isHighlighted ? 'var(--color-accent-500)' : 'var(--color-slate-700)'}
                          strokeWidth={isHighlighted ? 2 : 1.3}
                          strokeDasharray={edge.relation.toLowerCase().includes('vuln') ? '4 3' : undefined}
                          markerEnd={isHighlighted ? 'url(#graph-arrow-active)' : 'url(#graph-arrow)'}
                        />
                        {(isHighlighted || edges.length <= 18) && (
                          <text
                            x={midX}
                            y={midY - 5}
                            textAnchor="middle"
                            fontSize="9.5"
                            fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                            fill={isHighlighted ? 'var(--color-accent-300)' : 'var(--color-slate-500)'}
                            style={{ pointerEvents: 'none' }}
                          >
                            {edge.relation.length > 22 ? `${edge.relation.slice(0, 20)}..` : edge.relation}
                          </text>
                        )}
                      </g>
                    );
                  })}

                  {/* Nodes */}
                  {nodes.map((node) => {
                    const pos = positions[node.id];
                    if (!pos) return null;
                    const accent = getNodeAccent(node);
                    const isSelected = selectedNodeId === node.id;
                    const isConnected =
                      selectedNodeId !== null &&
                      edges.some(
                        (e) =>
                          (e.source === selectedNodeId && e.target === node.id) ||
                          (e.target === selectedNodeId && e.source === node.id),
                      );
                    const isDimmed = selectedNodeId !== null && !isSelected && !isConnected;
                    const shortLabel =
                      node.label.length > 18 ? `${node.label.slice(0, 17)}…` : node.label;
                    const boxW = Math.max(114, Math.min(168, shortLabel.length * 7.2 + 34));
                    const boxH = 42;

                    return (
                      <g
                        key={node.id}
                        transform={`translate(${pos.x}, ${pos.y})`}
                        onPointerDown={(e) => handleNodePointerDown(e, node.id)}
                        onClick={(e) => e.stopPropagation()}
                        opacity={isDimmed ? 0.3 : 1}
                        style={{ cursor: draggingId === node.id ? 'grabbing' : 'grab' }}
                      >
                        {isSelected && (
                          <rect
                            x={-boxW / 2 - 4}
                            y={-boxH / 2 - 4}
                            width={boxW + 8}
                            height={boxH + 8}
                            rx={12}
                            fill="none"
                            stroke="var(--color-accent-500)"
                            strokeOpacity={0.45}
                            strokeWidth={2}
                          />
                        )}
                        <rect
                          x={-boxW / 2}
                          y={-boxH / 2}
                          width={boxW}
                          height={boxH}
                          rx={9}
                          fill={accent.fill}
                          stroke={isSelected ? 'var(--color-accent-400)' : accent.stroke}
                          strokeWidth={isSelected ? 2 : 1.25}
                        />
                        <circle cx={-boxW / 2 + 12} cy={-7} r={3.5} fill={accent.dot} />
                        <text
                          x={-boxW / 2 + 21}
                          y={-4}
                          fontSize="9"
                          fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                          fill={accent.badgeText}
                        >
                          {node.type}
                        </text>
                        <text
                          x={boxW / 2 - 10}
                          y={-4}
                          textAnchor="end"
                          fontSize="8.5"
                          fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                          fill={
                            node.riskLevel === 'HIGH'
                              ? 'var(--color-rose-300)'
                              : node.riskLevel === 'MEDIUM'
                              ? 'var(--color-amber-300)'
                              : 'var(--color-slate-500)'
                          }
                        >
                          {node.riskLevel}
                        </text>
                        <text
                          x={0}
                          y={12}
                          textAnchor="middle"
                          fontSize="11"
                          fontWeight="600"
                          fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                          fill="var(--color-slate-100)"
                        >
                          {shortLabel}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>
            ) : (
              <div className="relative z-10 p-4 flex-1 flex flex-col justify-between">
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5 content-start">
                  {nodes.map((node) => {
                    const isSelected = selectedNode?.id === node.id;
                    return (
                      <button
                        key={node.id}
                        type="button"
                        onClick={() => setSelectedNodeId(node.id)}
                        className={`p-3 rounded-lg border text-start transition-colors cursor-pointer ${
                          isSelected
                            ? 'bg-slate-900 border-emerald-500/60'
                            : 'bg-slate-950/80 hover:bg-slate-900 border-slate-800/80'
                        }`}
                      >
                        <div className="flex items-center gap-1.5 font-medium text-xs text-slate-200 mb-1.5">
                          {getNodeIcon(node.type)}
                          <span className="truncate font-mono" dir="ltr">
                            {node.label}
                          </span>
                        </div>
                        <div className="flex items-center justify-between text-[10px] font-mono">
                          <span className="text-slate-500 uppercase">{node.type}</span>
                          <span
                            className={
                              node.riskLevel === 'HIGH'
                                ? 'text-rose-400'
                                : node.riskLevel === 'MEDIUM'
                                ? 'text-amber-400'
                                : 'text-emerald-400'
                            }
                          >
                            {node.riskLevel}
                          </span>
                        </div>
                      </button>
                    );
                  })}
                </div>

                {edges.length > 0 && (
                  <div className="mt-4 pt-3 border-t border-slate-800/80">
                    <div className="text-[11px] font-mono text-slate-500 mb-2">
                      {isAr ? 'العلاقات المرتبطة:' : 'Relationships:'}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {edges.map((e) => {
                        const srcNode = nodes.find((n) => n.id === e.source);
                        const tgtNode = nodes.find((n) => n.id === e.target);
                        return (
                          <div
                            key={e.id}
                            className="px-2 py-1 bg-slate-950 border border-slate-800 rounded-md text-[11px] font-mono text-slate-300 inline-flex items-center gap-1.5"
                          >
                            <span className="text-emerald-400">{srcNode?.label || e.source}</span>
                            <span className="text-slate-500">➔ {e.relation} ➔</span>
                            <span className="text-cyan-400">{tgtNode?.label || e.target}</span>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Scrollable Side Inspector & Controls */}
        <div className="lg:col-span-4 min-h-0 overflow-y-auto p-4 border-t lg:border-t-0 lg:border-s border-slate-800/80 space-y-4 bg-slate-950/60">
          {selectedNode && (
            <div className="p-3.5 bg-slate-900/60 border border-emerald-500/40 rounded-xl space-y-2 text-xs">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 min-w-0">
                  {getNodeIcon(selectedNode.type)}
                  <span className="font-semibold font-mono text-slate-100 truncate" dir="ltr">
                    {selectedNode.label}
                  </span>
                </div>
                <span className="text-[10px] font-mono text-emerald-300 shrink-0">
                  {selectedNode.type} · {selectedNode.riskLevel}
                </span>
              </div>
              {selectedNode.notes && (
                <p className="text-[11px] text-slate-400 leading-relaxed">{selectedNode.notes}</p>
              )}
              {selectedNodeEdges.length > 0 && (
                <div className="pt-2 border-t border-slate-800/80 space-y-1">
                  <div className="text-[10px] font-mono text-slate-500 uppercase">
                    {isAr ? `الارتباطات (${selectedNodeEdges.length})` : `Connections (${selectedNodeEdges.length})`}
                  </div>
                  <div className="space-y-1 max-h-36 overflow-y-auto">
                    {selectedNodeEdges.map((edge) => {
                      const isOutgoing = edge.source === selectedNode.id;
                      const otherId = isOutgoing ? edge.target : edge.source;
                      const otherNode = nodes.find((n) => n.id === otherId);
                      return (
                        <button
                          key={edge.id}
                          type="button"
                          onClick={() => setSelectedNodeId(otherId)}
                          className="w-full text-start px-2 py-1 rounded bg-slate-950/80 hover:bg-slate-950 border border-slate-800/70 text-[11px] font-mono flex items-center justify-between gap-2 cursor-pointer"
                        >
                          <span className="text-slate-500 truncate">
                            {isOutgoing ? `→ ${edge.relation}` : `← ${edge.relation}`}
                          </span>
                          <span className="text-cyan-300 truncate" dir="ltr">
                            {otherNode?.label || otherId}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Add Entity Form */}
          <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-3.5">
            <h3 className="text-xs font-semibold text-slate-200 mb-3 flex items-center gap-1.5">
              <Plus className="w-3.5 h-3.5 text-emerald-400" />
              <span>{isAr ? 'إضافة كيان جديد' : 'Add Entity Node'}</span>
            </h3>

            <form onSubmit={handleCreateNode} className="space-y-2.5 text-xs">
              <div>
                <label className="text-[11px] text-slate-400 mb-1 block">
                  {isAr ? 'اسم الكيان / المعرّف' : 'Node Label'}
                </label>
                <input
                  type="text"
                  value={newLabel}
                  onChange={(e) => setNewLabel(e.target.value)}
                  placeholder={isAr ? '@target_handle أو 1.1.1.1 أو port:443' : '@handle, IP, or port:443'}
                  dir="ltr"
                  className="w-full h-8 bg-slate-950 border border-slate-800 rounded-lg px-2.5 text-xs text-slate-200 focus:outline-none focus:border-emerald-500/50 font-mono"
                />
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="text-[11px] text-slate-400 mb-1 block">{isAr ? 'النوع' : 'Type'}</label>
                  <select
                    value={newType}
                    onChange={(e) => setNewType(e.target.value as GraphNode['type'])}
                    className="w-full h-8 bg-slate-950 border border-slate-800 rounded-lg px-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500/50 font-mono"
                  >
                    <option value="HANDLE">HANDLE</option>
                    <option value="IP">IP</option>
                    <option value="DOMAIN">DOMAIN</option>
                    <option value="DEVICE">DEVICE</option>
                    <option value="SERVICE">SERVICE</option>
                    <option value="CVE">CVE</option>
                    <option value="LINK">LINK</option>
                    <option value="EMAIL">EMAIL</option>
                    <option value="WALLET">WALLET</option>
                  </select>
                </div>

                <div>
                  <label className="text-[11px] text-slate-400 mb-1 block">{isAr ? 'الخطورة' : 'Risk'}</label>
                  <select
                    value={newRisk}
                    onChange={(e) => setNewRisk(e.target.value as 'LOW' | 'MEDIUM' | 'HIGH')}
                    className="w-full h-8 bg-slate-950 border border-slate-800 rounded-lg px-2 text-xs text-slate-200 focus:outline-none focus:border-emerald-500/50 font-mono"
                  >
                    <option value="LOW">LOW</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="HIGH">HIGH</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="text-[11px] text-slate-400 mb-1 block">
                  {isAr ? 'ملاحظات (اختياري)' : 'Notes (optional)'}
                </label>
                <input
                  type="text"
                  value={newNotes}
                  onChange={(e) => setNewNotes(e.target.value)}
                  placeholder={isAr ? 'تفاصيل البنية أو الجهاز...' : 'Device or infrastructure details...'}
                  className="w-full h-8 bg-slate-950 border border-slate-800 rounded-lg px-2.5 text-xs text-slate-200 focus:outline-none focus:border-emerald-500/50"
                />
              </div>

              <button
                type="submit"
                className="w-full h-8 bg-accent-500 hover:bg-accent-400 text-[var(--ui-accent-fg)] font-semibold text-xs rounded-lg transition-colors cursor-pointer"
              >
                {isAr ? 'إضافة إلى الخريطة' : 'Add Entity'}
              </button>
            </form>
          </div>

          {/* Connect Entities Form */}
          {nodes.length >= 2 && (
            <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-3.5">
              <h3 className="text-xs font-semibold text-slate-200 mb-3">
                {isAr ? 'ربط عقدتين' : 'Connect Entities'}
              </h3>

              <form onSubmit={handleCreateEdge} className="space-y-2.5 text-xs">
                <div>
                  <label className="text-[11px] text-slate-400 mb-1 block">{isAr ? 'المصدر' : 'Source'}</label>
                  <select
                    value={sourceId}
                    onChange={(e) => setSourceId(e.target.value)}
                    className="w-full h-8 bg-slate-950 border border-slate-800 rounded-lg px-2 text-xs text-slate-200 font-mono"
                  >
                    <option value="">{isAr ? '-- اختر --' : '-- Select --'}</option>
                    {nodes.map((n) => (
                      <option key={n.id} value={n.id}>
                        {n.label} ({n.type})
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="text-[11px] text-slate-400 mb-1 block">{isAr ? 'الهدف' : 'Target'}</label>
                  <select
                    value={targetId}
                    onChange={(e) => setTargetId(e.target.value)}
                    className="w-full h-8 bg-slate-950 border border-slate-800 rounded-lg px-2 text-xs text-slate-200 font-mono"
                  >
                    <option value="">{isAr ? '-- اختر --' : '-- Select --'}</option>
                    {nodes.map((n) => (
                      <option key={n.id} value={n.id}>
                        {n.label} ({n.type})
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="text-[11px] text-slate-400 mb-1 block">{isAr ? 'العلاقة' : 'Relation'}</label>
                  <input
                    type="text"
                    value={relationText}
                    onChange={(e) => setRelationText(e.target.value)}
                    placeholder={isAr ? 'يرتبط بـ / يشغّل' : 'Runs / Exposes'}
                    className="w-full h-8 bg-slate-950 border border-slate-800 rounded-lg px-2.5 text-xs text-slate-200 font-mono"
                  />
                </div>

                <button
                  type="submit"
                  className="w-full h-8 bg-indigo-500 hover:bg-indigo-400 text-white font-semibold text-xs rounded-lg transition-colors cursor-pointer"
                >
                  {isAr ? 'إنشاء العلاقة' : 'Connect'}
                </button>
              </form>
            </div>
          )}
        </div>
      </div>

      <ConfirmDialogModal
        isOpen={confirmClearGraph}
        title={isAr ? 'تأكيد مسح شبكة العلاقات' : 'Confirm Clear Entity Graph'}
        message={
          isAr
            ? `هل أنت متأكد من حذف جميع العقد والعلاقات (${nodes.length} عقدة و ${edges.length} علاقة) من خريطة العلاقات؟`
            : `Are you sure you want to remove all ${nodes.length} nodes and ${edges.length} edges from the entity graph?`
        }
        confirmLabel={isAr ? 'نعم، مسح الخريطة' : 'Yes, Clear Graph'}
        cancelLabel={isAr ? 'إلغاء' : 'Cancel'}
        tone="danger"
        lang={lang}
        onConfirm={() => {
          onClearGraph();
          setSelectedNodeId(null);
          setManualPositions({});
          setConfirmClearGraph(false);
        }}
        onCancel={() => setConfirmClearGraph(false)}
      />
    </div>
  );
};
