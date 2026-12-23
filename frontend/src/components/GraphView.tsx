import { useEffect, useRef } from 'react'
import cytoscape from 'cytoscape'
import dagre from 'cytoscape-dagre'
import type { GraphData } from '../api'
import { useApp } from '../context'

cytoscape.use(dagre)

export type LayoutName = 'dagre' | 'cose' | 'concentric' | 'breadthfirst'

interface Props {
  data: GraphData
  layout?: LayoutName
  rootId?: string
  onOpen?: (type: string, docId: string) => void
  height?: number | string
  showEdgeLabels?: boolean
}

// Interactive dependency graph rendered on canvas with Cytoscape.js.
export default function GraphView({ data, layout = 'dagre', rootId, onOpen, height = 560, showEdgeLabels = true }: Props) {
  const el = useRef<HTMLDivElement>(null)
  const cy = useRef<cytoscape.Core | null>(null)
  const { typeOf, relationLabel } = useApp()

  useEffect(() => {
    if (!el.current) return
    const elements: cytoscape.ElementDefinition[] = [
      ...data.nodes.map((n) => ({
        data: {
          id: n.id,
          label: n.name,
          type: n.type,
          docId: n.docId,
          colour: typeOf(n.type)?.colour ?? '#6c757d',
          critical: n.criticality?.startsWith('C1') ? 1 : 0,
          root: n.id === rootId ? 1 : 0,
        },
      })),
      ...data.edges.map((e) => ({ data: { id: 'e' + e.id, source: e.from, target: e.to, label: relationLabel(e.type, 'out') } })),
    ]
    const layoutOpts: any =
      layout === 'dagre'
        ? { name: 'dagre', rankDir: 'LR', nodeSep: 30, rankSep: 110, edgeSep: 10, animate: false }
        : layout === 'cose'
          ? { name: 'cose', animate: false, nodeRepulsion: 9000, idealEdgeLength: 110 }
          : layout === 'concentric'
            ? { name: 'concentric', animate: false, minNodeSpacing: 40, concentric: (n: any) => n.degree() }
            : { name: 'breadthfirst', directed: true, spacingFactor: 1.2, animate: false, roots: rootId ? [rootId] : undefined }

    const instance = cytoscape({
      container: el.current,
      elements,
      wheelSensitivity: 0.25,
      minZoom: 0.15,
      maxZoom: 3,
      style: [
        {
          selector: 'node',
          style: {
            'background-color': 'data(colour)',
            label: 'data(label)',
            color: '#1d2433',
            'font-size': 11,
            'text-valign': 'bottom',
            'text-margin-y': 5,
            'text-wrap': 'wrap',
            'text-max-width': '130px',
            width: 26,
            height: 26,
            'border-width': 2,
            'border-color': '#fff',
          },
        },
        { selector: 'node[critical = 1]', style: { 'border-color': '#c0392b', 'border-width': 3 } },
        { selector: 'node[root = 1]', style: { width: 38, height: 38, 'font-weight': 'bold' } },
        {
          selector: 'edge',
          style: {
            width: 1.6,
            'line-color': '#9aa5b8',
            'target-arrow-color': '#9aa5b8',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            label: showEdgeLabels ? 'data(label)' : '',
            'font-size': 9,
            color: '#5a6478',
            'text-rotation': 'autorotate',
            'text-background-color': '#fff',
            'text-background-opacity': 0.85,
            'text-background-padding': '2px',
          },
        },
        { selector: '.faded', style: { opacity: 0.15 } },
        { selector: 'node.hl', style: { 'border-color': '#f2b134', 'border-width': 4 } },
        { selector: 'edge.hl', style: { 'line-color': '#f2b134', 'target-arrow-color': '#f2b134', width: 2.6 } },
      ],
      layout: layoutOpts,
    })

    instance.on('mouseover', 'node', (e) => {
      const n = e.target
      const hood = n.closedNeighborhood()
      instance.elements().not(hood).addClass('faded')
      hood.addClass('hl')
    })
    instance.on('mouseout', 'node', () => instance.elements().removeClass('faded hl'))
    instance.on('tap', 'node', (e) => onOpen?.(e.target.data('type'), e.target.data('docId')))
    cy.current = instance
    return () => instance.destroy()
  }, [data, layout, rootId, onOpen, typeOf, relationLabel, showEdgeLabels])

  return (
    <div className="graph-wrap">
      <div ref={el} className="graph" style={{ height }} />
      <div className="graph-tools">
        <button className="btn small ghost" onClick={() => cy.current?.fit(undefined, 30)}>Fit</button>
        <button
          className="btn small ghost"
          onClick={() => {
            const png = cy.current?.png({ full: true, scale: 2, bg: '#ffffff' })
            if (!png) return
            const a = document.createElement('a')
            a.href = png
            a.download = 'taisclann-graph.png'
            a.click()
          }}
        >
          Save PNG
        </button>
      </div>
    </div>
  )
}
