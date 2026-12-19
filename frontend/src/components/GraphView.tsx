import { useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router'
import cytoscape, { type Core } from 'cytoscape'
import { RISK_HEX } from '@/lib/format'
import type { GraphEl, RiskLevel } from '@/lib/types'

// Lucide icon paths (MIT), drawn inside each node.
const ICON_PATHS: Record<string, string> = {
  email: '<rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/>',
  campaign: '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/>',
  ip: '<rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><path d="M6 6h.01M6 18h.01"/>',
  domain: '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20M2 12h20"/>',
  url: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
  sha256: '<path d="m21.44 11.05-9.19 9.19a6 6 0 0 1-8.49-8.49l8.57-8.57A4 4 0 1 1 18 8.84l-8.59 8.57a2 2 0 0 1-2.83-2.83l8.49-8.48"/>',
}
const TYPE_STYLE: Record<string, { color: string; label: string }> = {
  email: { color: '#e6ecff', label: 'Email' },
  campaign: { color: '#ff4d8d', label: 'Campaign' },
  ip: { color: '#8b5cf6', label: 'Sending server (IP)' },
  domain: { color: '#fbbf24', label: 'Domain' },
  url: { color: '#38e1ff', label: 'Link' },
  sha256: { color: '#34d399', label: 'Attachment' },
}
const icon = (type: string) => `data:image/svg+xml;utf8,${encodeURIComponent(
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="${TYPE_STYLE[type]?.color ?? '#94a3b8'}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${ICON_PATHS[type] ?? ''}</svg>`)}`
// What an arrow from an email to an indicator means, in words.
const REL: Record<string, string> = { ip: 'sent via', domain: 'references', url: 'links to', sha256: 'attaches' }

type Selected = { kind: 'node' | 'edge'; data: Record<string, unknown> } | null

export default function GraphView({ nodes, edges, height = 560 }: { nodes: GraphEl[]; edges: GraphEl[]; height?: number }) {
  const box = useRef<HTMLDivElement>(null)
  const cy = useRef<Core | null>(null)
  const [selected, setSelected] = useState<Selected>(null)

  const elements = useMemo(() => {
    const typeOf = Object.fromEntries(nodes.map((n) => [n.data.id, String(n.data.type)]))
    const labelled = edges.map((e) => {
      const d = e.data
      const rel = d.kind === 'member' ? 'includes' : d.kind === 'similar_content' ? 'similar wording'
        : REL[typeOf[String(d.target)]] ?? 'related to'
      return { data: { ...d, rel } }
    })
    return [...nodes, ...labelled]
  }, [nodes, edges])

  useEffect(() => {
    if (!box.current) return
    const inst = cytoscape({
      container: box.current,
      elements,
      minZoom: 0.25, maxZoom: 2.5, wheelSensitivity: 0.25,
      style: [
        { selector: 'node', style: {
          'background-color': '#0a0f24', 'background-image': (n: cytoscape.NodeSingular) => icon(n.data('type')),
          'background-width': '56%', 'background-height': '56%',
          'border-width': 2, 'border-color': (n: cytoscape.NodeSingular) => TYPE_STYLE[n.data('type')]?.color ?? '#94a3b8',
          width: 38, height: 38, shape: 'ellipse',
          label: 'data(label)', color: '#c9d3f5', 'font-size': 13, 'font-family': 'Arial, Helvetica, sans-serif', 'text-valign': 'bottom', 'text-margin-y': 6,
          'text-wrap': 'wrap', 'text-max-width': '170px',
          'text-background-color': '#060814', 'text-background-opacity': 0.75, 'text-background-padding': '2px',
        } },
        // an email's ring shows its risk level
        { selector: 'node[type="email"][risk_level]', style: {
          'border-width': 3, 'border-color': (n: cytoscape.NodeSingular) => RISK_HEX[n.data('risk_level') as RiskLevel] } },
        { selector: 'node[type="campaign"]', style: { width: 54, height: 54, shape: 'hexagon', 'border-width': 3,
          'font-size': 15, 'font-weight': 600, color: '#ff8fb6' } },
        { selector: 'edge', style: {
          width: 1.4, 'line-color': '#3b4675', 'curve-style': 'bezier', 'target-arrow-shape': 'triangle',
          'target-arrow-color': '#3b4675', 'arrow-scale': 0.9,
          label: 'data(rel)', 'font-size': 11, 'font-family': 'Arial, Helvetica, sans-serif', color: '#a9b4dc', 'text-rotation': 'autorotate',
          'text-background-color': '#060814', 'text-background-opacity': 0.9, 'text-background-padding': '2px',
        } },
        { selector: 'edge[kind="member"]', style: { 'line-color': '#ff4d8d', 'target-arrow-color': '#ff4d8d',
          'line-style': 'dashed', color: '#ff8fb6' } },
        { selector: 'edge[kind="similar_content"]', style: { 'line-color': '#fbbf24', 'target-arrow-shape': 'none', width: 2 } },
        { selector: ':selected', style: { 'border-color': '#38e1ff', 'border-width': 4, 'line-color': '#38e1ff',
          'target-arrow-color': '#38e1ff' } },
        { selector: '.faded', style: { opacity: 0.15 } },
      ],
      layout: { name: 'cose', animate: false, padding: 30, nodeRepulsion: () => 180000, idealEdgeLength: () => 120,
        componentSpacing: 60, nodeOverlap: 60, gravity: 0.3, numIter: 2500 },
    })
    // focus: clicking a node highlights it and its direct relationships
    inst.on('tap', 'node', (e) => {
      setSelected({ kind: 'node', data: e.target.data() })
      inst.elements().addClass('faded')
      e.target.closedNeighborhood().removeClass('faded')
    })
    inst.on('tap', 'edge', (e) => {
      setSelected({ kind: 'edge', data: e.target.data() })
      inst.elements().addClass('faded')
      e.target.union(e.target.connectedNodes()).removeClass('faded')
    })
    inst.on('tap', (e) => { if (e.target === inst) { setSelected(null); inst.elements().removeClass('faded') } })
    cy.current = inst
    return () => inst.destroy()
  }, [elements])

  const d = selected?.data
  return (
    <div className="grid gap-3 lg:grid-cols-[1fr_300px]">
      <div className="relative overflow-hidden rounded-xl border border-ion/15 bg-[radial-gradient(ellipse_at_center,#0d1430_0%,#060814_75%)]">
        <div ref={box} style={{ height }} aria-label="Campaign relationship graph" />
        <div className="pointer-events-none absolute bottom-2 left-2 flex flex-wrap gap-x-3 gap-y-1 rounded-md bg-background/85 px-2.5 py-1.5 text-[11px]">
          {Object.entries(TYPE_STYLE).map(([k, v]) => (
            <span key={k} className="flex items-center gap-1.5"><img src={icon(k)} alt="" className="size-3.5" />{v.label}</span>
          ))}
        </div>
        <button className="absolute right-2 top-2 rounded-md border bg-background/80 px-2 py-1 text-xs hover:bg-accent"
          onClick={() => { cy.current?.elements().removeClass('faded'); cy.current?.fit(undefined, 40); setSelected(null) }}>Reset view</button>
      </div>
      <div className="rounded-xl border bg-card p-4 text-sm">
        {!d ? <p className="text-muted-foreground">Click any node to highlight what it is connected to, or click an arrow to see why two things are linked.</p>
          : selected?.kind === 'node' ? (
            <div className="space-y-2">
              <div className="flex items-center gap-2 text-xs text-muted-foreground"><img src={icon(String(d.type))} alt="" className="size-4" />{TYPE_STYLE[String(d.type)]?.label}</div>
              <div className="break-all font-mono text-xs">{String(d.value ?? d.label)}</div>
              {d.type === 'email' && <>
                <div className="text-muted-foreground">Risk: {String(d.risk_level ?? 'unknown')} ({String(d.risk_score ?? '–')}/100){d.is_demo ? '. Demo data.' : ''}</div>
                <Link className="text-primary hover:underline" to={`/investigations/${d.id}`}>Open investigation</Link>
              </>}
              {d.type === 'campaign' && <div className="text-muted-foreground">{String(d.confidence)} confidence{d.is_demo ? '. Demo data.' : ''}</div>}
              {d.shared_by != null && <div className="text-muted-foreground">Shared by {String(d.shared_by)} emails</div>}
            </div>
          ) : (
            <div className="space-y-2">
              <div className="text-xs text-muted-foreground">Relationship: {String(d.rel)}</div>
              <div>{String(d.evidence)}</div>
              {d.strength != null && <div className="text-muted-foreground">Strength: {String(d.strength)}</div>}
            </div>
          )}
      </div>
    </div>
  )
}
