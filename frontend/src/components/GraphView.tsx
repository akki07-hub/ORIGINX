import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router'
import cytoscape, { type Core } from 'cytoscape'
import { RISK_HEX } from '@/lib/format'
import type { GraphEl, RiskLevel } from '@/lib/types'

const TYPE_STYLE: Record<string, { color: string; shape: cytoscape.Css.NodeShape; label: string }> = {
  email: { color: '#64748b', shape: 'round-rectangle', label: 'Email' },
  campaign: { color: '#0ea5c4', shape: 'hexagon', label: 'Campaign' },
  ip: { color: '#a78bfa', shape: 'diamond', label: 'IP address' },
  domain: { color: '#e6b33c', shape: 'ellipse', label: 'Domain' },
  url: { color: '#e8692a', shape: 'triangle', label: 'URL' },
  sha256: { color: '#f472b6', shape: 'rectangle', label: 'Attachment hash' },
}
type Selected = { kind: 'node' | 'edge'; data: Record<string, unknown> } | null

export default function GraphView({ nodes, edges, height = 520 }: { nodes: GraphEl[]; edges: GraphEl[]; height?: number }) {
  const box = useRef<HTMLDivElement>(null)
  const cy = useRef<Core | null>(null)
  const [selected, setSelected] = useState<Selected>(null)

  useEffect(() => {
    if (!box.current) return
    const inst = cytoscape({
      container: box.current,
      elements: [...nodes, ...edges],
      minZoom: 0.3, maxZoom: 2.5, wheelSensitivity: 0.25,
      style: [
        { selector: 'node', style: {
          'background-color': (n: cytoscape.NodeSingular) => TYPE_STYLE[n.data('type')]?.color ?? '#94a3b8',
          shape: (n: cytoscape.NodeSingular) => TYPE_STYLE[n.data('type')]?.shape ?? 'ellipse',
          label: 'data(label)', color: '#cbd5e1', 'font-size': 9, 'text-valign': 'bottom', 'text-margin-y': 4,
          'text-wrap': 'ellipsis', 'text-max-width': '120px', width: 22, height: 22,
          'border-width': 2, 'border-color': '#0b1220' } },
        // risk shows as the email node's ring, so fills stay one colour per indicator type
        { selector: 'node[type="email"][risk_level]', style: {
          'border-width': 3, 'border-color': (n: cytoscape.NodeSingular) => RISK_HEX[n.data('risk_level') as RiskLevel] } },
        { selector: 'node[type="campaign"]', style: { width: 34, height: 34 } },
        { selector: 'edge', style: { width: 1.5, 'line-color': '#334155', 'curve-style': 'bezier', opacity: 0.9 } },
        { selector: 'edge[kind="member"]', style: { 'line-color': '#0ea5c4', 'line-style': 'dashed' } },
        { selector: 'edge[kind="similar_content"]', style: { 'line-color': '#e6b33c', width: 2 } },
        { selector: ':selected', style: { 'border-color': '#22d3ee', 'border-width': 3, 'line-color': '#22d3ee' } },
      ],
      layout: { name: 'cose', animate: false, padding: 40, nodeRepulsion: () => 400000, idealEdgeLength: () => 110,
        componentSpacing: 80, nodeOverlap: 40, gravity: 0.2, numIter: 2500 },
    })
    inst.on('tap', 'node', (e) => setSelected({ kind: 'node', data: e.target.data() }))
    inst.on('tap', 'edge', (e) => setSelected({ kind: 'edge', data: e.target.data() }))
    inst.on('tap', (e) => { if (e.target === inst) setSelected(null) })
    cy.current = inst
    return () => inst.destroy()
  }, [nodes, edges])

  const d = selected?.data
  return (
    <div className="grid gap-3 lg:grid-cols-[1fr_280px]">
      <div className="relative rounded-lg border bg-[oklch(0.18_0.02_262)]">
        <div ref={box} style={{ height }} aria-label="Campaign relationship graph" />
        <div className="pointer-events-none absolute bottom-2 left-2 flex flex-wrap gap-x-3 gap-y-1 rounded bg-background/80 px-2 py-1 text-[11px]">
          {Object.entries(TYPE_STYLE).map(([k, v]) => (
            <span key={k} className="flex items-center gap-1"><span className="size-2 rounded-sm" style={{ background: v.color }} />{v.label}</span>
          ))}
        </div>
        <button className="absolute right-2 top-2 rounded border bg-background/80 px-2 py-1 text-xs hover:bg-accent" onClick={() => cy.current?.fit(undefined, 30)}>Fit</button>
      </div>
      <div className="rounded-lg border p-3 text-sm">
        {!d ? <p className="text-muted-foreground">Click a node or connection to inspect its evidence.</p> : selected?.kind === 'node' ? (
          <div className="space-y-2">
            <div className="text-xs uppercase tracking-wide text-muted-foreground">{TYPE_STYLE[String(d.type)]?.label}</div>
            <div className="break-all font-mono text-xs">{String(d.value ?? d.id)}</div>
            {d.type === 'email' && <>
              <div>{String(d.label)}</div>
              <div className="text-muted-foreground">Risk: {String(d.risk_level ?? '—')} ({String(d.risk_score ?? '—')}/100){d.is_demo ? ' · demo data' : ''}</div>
              <Link className="text-primary hover:underline" to={`/investigations/${d.id}`}>Open investigation →</Link>
            </>}
            {d.type === 'campaign' && <div className="text-muted-foreground">{String(d.confidence)} confidence{d.is_demo ? ' · demo data' : ''}</div>}
            {d.shared_by != null && <div className="text-muted-foreground">Seen in {String(d.shared_by)} investigation(s)</div>}
          </div>
        ) : (
          <div className="space-y-2">
            <div className="text-xs uppercase tracking-wide text-muted-foreground">Connection evidence</div>
            <div>{String(d.evidence)}</div>
            {d.strength != null && <div className="text-muted-foreground">Strength: {String(d.strength)}</div>}
          </div>
        )}
      </div>
    </div>
  )
}
