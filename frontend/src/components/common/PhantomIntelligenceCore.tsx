import React, { useState } from "react";

interface NodeData {
  id: string;
  label: string;
  category: "APPLICATION" | "ENDPOINT" | "IDENTITY" | "ROLE" | "RESOURCE" | "WORKFLOW" | "RELATION";
  x: number;
  y: number;
  status: "ACTIVE" | "VERIFIED" | "MONITORED";
  detail: string;
}

const NODES: NodeData[] = [
  { id: "app", label: "App Target", category: "APPLICATION", x: 250, y: 250, status: "ACTIVE", detail: "Root Target: Staging Gateway" },
  { id: "ep1", label: "/api/v1/users", category: "ENDPOINT", x: 140, y: 150, status: "VERIFIED", detail: "REST Endpoint: GET, POST" },
  { id: "ep2", label: "/api/v1/billing", category: "ENDPOINT", x: 360, y: 140, status: "MONITORED", detail: "REST Endpoint: Idempotent POST" },
  { id: "id1", label: "Ident: Alice", category: "IDENTITY", x: 100, y: 280, status: "VERIFIED", detail: "Standard User Token (Bearer)" },
  { id: "id2", label: "Ident: Bob", category: "IDENTITY", x: 150, y: 380, status: "VERIFIED", detail: "Privileged Admin Token" },
  { id: "role", label: "RBAC Matrix", category: "ROLE", x: 260, y: 390, status: "ACTIVE", detail: "Tenant Isolation & Scope Boundary" },
  { id: "res", label: "Vault Keys", category: "RESOURCE", x: 380, y: 350, status: "MONITORED", detail: "Encrypted Storage (AES-256)" },
  { id: "wf", label: "Checkout Flow", category: "WORKFLOW", x: 370, y: 240, status: "ACTIVE", detail: "Multi-step State Machine" },
];

const EDGES = [
  { from: "app", to: "ep1" },
  { from: "app", to: "ep2" },
  { from: "ep1", to: "id1" },
  { from: "ep2", to: "res" },
  { from: "id1", to: "role" },
  { from: "id2", to: "role" },
  { from: "role", to: "app" },
  { from: "ep2", to: "wf" },
  { from: "wf", to: "res" },
];

export const PhantomIntelligenceCore: React.FC = () => {
  const [hoveredNode, setHoveredNode] = useState<NodeData | null>(null);

  return (
    <div className="relative w-full aspect-square max-w-[540px] mx-auto flex items-center justify-center select-none">
      {/* Background radial glow */}
      <div className="absolute inset-0 bg-gradient-to-tr from-[#00E6A0]/10 via-[#28C7F0]/5 to-transparent rounded-full blur-3xl pointer-events-none" />

      {/* Coordinate & Telemetry Watermarks */}
      <div className="absolute top-2 left-2 font-mono text-[9px] text-[#607186] tracking-wider z-10">
        SYS.CORE: ACTIVE // LAT: 37.7749 LON: -122.4194
      </div>
      <div className="absolute bottom-2 right-2 font-mono text-[9px] text-[#00E6A0] tracking-wider z-10 flex items-center gap-1.5">
        <span className="w-1.5 h-1.5 rounded-full bg-[#00E6A0] animate-ping" />
        TOPOLOGY: SYNCHRONIZED
      </div>

      {/* Main SVG Visualization */}
      <svg
        viewBox="0 0 500 500"
        className="w-full h-full relative z-10 overflow-visible"
      >
        <defs>
          <radialGradient id="coreGlow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#00E6A0" stopOpacity="0.8" />
            <stop offset="60%" stopColor="#00E6A0" stopOpacity="0.2" />
            <stop offset="100%" stopColor="#00E6A0" stopOpacity="0" />
          </radialGradient>
          <linearGradient id="edgePulse" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#28C7F0" stopOpacity="0.6" />
            <stop offset="50%" stopColor="#00E6A0" stopOpacity="0.9" />
            <stop offset="100%" stopColor="#28C7F0" stopOpacity="0.2" />
          </linearGradient>
        </defs>

        {/* Outer Orbital Rings with Slow Rotation */}
        <g className="animate-spin-slow origin-[250px_250px]">
          <circle
            cx="250"
            cy="250"
            r="220"
            fill="none"
            stroke="#1D2B3A"
            strokeWidth="1"
            strokeDasharray="4 8"
          />
          <circle
            cx="250"
            cy="250"
            r="170"
            fill="none"
            stroke="#1D2B3A"
            strokeWidth="1"
            strokeDasharray="2 12"
          />
          {/* Degree ticks */}
          <line x1="250" y1="28" x2="250" y2="34" stroke="#00E6A0" strokeWidth="1.5" />
          <line x1="250" y1="466" x2="250" y2="472" stroke="#28C7F0" strokeWidth="1.5" />
          <line x1="28" y1="250" x2="34" y2="250" stroke="#607186" strokeWidth="1.5" />
          <line x1="466" y1="250" x2="472" y2="250" stroke="#607186" strokeWidth="1.5" />
        </g>

        {/* Counter-rotating Inner Technical Ring */}
        <g className="animate-spin-reverse-slow origin-[250px_250px]">
          <circle
            cx="250"
            cy="250"
            r="110"
            fill="none"
            stroke="#1D2B3A"
            strokeWidth="1.5"
            strokeDasharray="8 6"
          />
          <path
            d="M 250 140 A 110 110 0 0 1 360 250"
            fill="none"
            stroke="#00E6A0"
            strokeWidth="2"
            strokeOpacity="0.4"
          />
        </g>

        {/* Crosshair coordinate lines */}
        <line x1="70" y1="250" x2="430" y2="250" stroke="#1D2B3A" strokeWidth="0.8" strokeDasharray="2 6" />
        <line x1="250" y1="70" x2="250" y2="430" stroke="#1D2B3A" strokeWidth="0.8" strokeDasharray="2 6" />

        {/* Connecting Edges */}
        {EDGES.map((edge, i) => {
          const fromNode = NODES.find((n) => n.id === edge.from);
          const toNode = NODES.find((n) => n.id === edge.to);
          if (!fromNode || !toNode) return null;

          const isHighlighted =
            hoveredNode && (hoveredNode.id === edge.from || hoveredNode.id === edge.to);

          return (
            <line
              key={i}
              x1={fromNode.x}
              y1={fromNode.y}
              x2={toNode.x}
              y2={toNode.y}
              stroke={isHighlighted ? "url(#edgePulse)" : "#1D2B3A"}
              strokeWidth={isHighlighted ? 2 : 1.2}
              strokeDasharray={isHighlighted ? "none" : "3 3"}
              className="transition-all duration-300"
            />
          );
        })}

        {/* Center Phantom Core Sphere */}
        <circle cx="250" cy="250" r="42" fill="url(#coreGlow)" />
        <circle
          cx="250"
          cy="250"
          r="26"
          fill="#0E1723"
          stroke="#00E6A0"
          strokeWidth="2"
          className="shadow-[0_0_15px_#00E6A0]"
        />
        {/* Core Glyph / Shield Center */}
        <g transform="translate(240, 240)">
          <path
            d="M10 2 L18 5 L18 11 C18 16 14 19 10 20 C6 19 2 16 2 11 L2 5 Z"
            fill="none"
            stroke="#00E6A0"
            strokeWidth="1.8"
          />
          <circle cx="10" cy="10" r="2.5" fill="#00E6A0" />
        </g>

        {/* Conceptual Layer Nodes */}
        {NODES.filter((n) => n.id !== "app").map((node) => {
          const isHovered = hoveredNode?.id === node.id;
          const nodeColor =
            node.category === "ENDPOINT"
              ? "#28C7F0"
              : node.category === "IDENTITY"
              ? "#00E6A0"
              : node.category === "ROLE"
              ? "#E9BA55"
              : "#F0F5F9";

          return (
            <g
              key={node.id}
              className="cursor-pointer group"
              onMouseEnter={() => setHoveredNode(node)}
              onMouseLeave={() => setHoveredNode(null)}
            >
              {/* Node Aura */}
              <circle
                cx={node.x}
                cy={node.y}
                r={isHovered ? 16 : 10}
                fill={nodeColor}
                fillOpacity={isHovered ? 0.25 : 0.08}
                className="transition-all duration-200"
              />
              {/* Outer ring */}
              <circle
                cx={node.x}
                cy={node.y}
                r={isHovered ? 8 : 6}
                fill="#0E1723"
                stroke={nodeColor}
                strokeWidth={isHovered ? 2 : 1.5}
                className="transition-all duration-200"
              />
              {/* Center pip */}
              <circle cx={node.x} cy={node.y} r={2} fill={nodeColor} />

              {/* Node Label */}
              <text
                x={node.x}
                y={node.y + 18}
                fill={isHovered ? "#F0F5F9" : "#91A1B4"}
                fontSize="9"
                fontFamily="JetBrains Mono"
                textAnchor="middle"
                className="transition-colors duration-200 select-none font-medium"
              >
                {node.label}
              </text>
            </g>
          );
        })}
      </svg>

      {/* Active Node Detail Card Overlay */}
      {hoveredNode && (
        <div className="absolute bottom-6 left-1/2 -translate-x-1/2 bg-[#0E1723]/95 border border-[#1D2B3A] rounded-lg px-3.5 py-2 shadow-2xl backdrop-blur-md z-30 pointer-events-none min-w-[220px]">
          <div className="flex items-center justify-between gap-2 border-b border-[#1D2B3A] pb-1 mb-1">
            <span className="font-mono text-[10px] text-[#00E6A0] font-semibold">
              {hoveredNode.category}
            </span>
            <span className="font-mono text-[9px] text-[#91A1B4]">
              {hoveredNode.status}
            </span>
          </div>
          <p className="font-mono text-xs text-[#F0F5F9] font-medium">{hoveredNode.label}</p>
          <p className="font-mono text-[10px] text-[#607186] mt-0.5">{hoveredNode.detail}</p>
        </div>
      )}
    </div>
  );
};
