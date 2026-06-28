import { useEffect, useRef } from 'react';
import cytoscape from 'cytoscape';
import PanelChrome from './PanelChrome';

const SEVERITY_COLORS = {
  critical: '#f43f5e',
  high: '#fb923c',
  medium: '#facc15',
  low: '#60a5fa',
};

export default function AttackGraph({ events, stats }) {
  const containerRef = useRef(null);
  const cyRef = useRef(null);

  useEffect(() => {
    if (!containerRef.current) return;

    cyRef.current = cytoscape({
      container: containerRef.current,
      style: [
        {
          selector: 'node',
          style: {
            'background-color': '#1a2030',
            'border-width': 2,
            'border-color': '#5eead4',
            label: 'data(label)',
            color: '#9aa8be',
            'font-size': 8,
            'font-family': 'IBM Plex Mono, monospace',
            'text-valign': 'bottom',
            'text-margin-y': 6,
            width: 14,
            height: 14,
          },
        },
        {
          selector: 'node.api-node',
          style: {
            'border-color': '#60a5fa',
            'background-color': '#0f1a2e',
          },
        },
        {
          selector: 'node.external-node',
          style: {
            'border-color': '#a78bfa',
            'background-color': '#1a1030',
            shape: 'hexagon',
            width: 16,
            height: 16,
          },
        },
        {
          selector: 'node.target-node',
          style: {
            'border-color': '#f43f5e',
            'background-color': '#2a1018',
            width: 22,
            height: 22,
            'border-width': 3,
          },
        },
        {
          selector: 'node.vuln',
          style: {
            'background-color': '#2a1018',
            'border-color': 'data(color)',
            shape: 'diamond',
            width: 18,
            height: 18,
          },
        },
        {
          selector: 'node.severity-critical',
          style: { 'border-color': SEVERITY_COLORS.critical },
        },
        {
          selector: 'node.severity-high',
          style: { 'border-color': SEVERITY_COLORS.high },
        },
        {
          selector: 'edge',
          style: {
            width: 1.5,
            'line-color': 'rgba(94, 234, 212, 0.25)',
            'target-arrow-color': 'rgba(94, 234, 212, 0.25)',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
          },
        },
        {
          selector: 'edge.api',
          style: {
            'line-color': '#60a5fa',
            'target-arrow-color': '#60a5fa',
            'line-style': 'dashed',
            width: 2,
          },
        },
        {
          selector: 'edge.external',
          style: {
            'line-color': '#a78bfa',
            'target-arrow-color': '#a78bfa',
            'line-style': 'dotted',
            width: 2,
          },
        },
        {
          selector: 'edge.vulnerable',
          style: {
            'line-color': '#f43f5e',
            'target-arrow-color': '#f43f5e',
            width: 2,
          },
        },
      ],
      layout: { name: 'cose', animate: true, animationDuration: 400, padding: 30 },
      wheelSensitivity: 0.3,
    });

    return () => cyRef.current?.destroy();
  }, []);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;

    const relevant = [...events];
    const targetHost = stats?.geo?.host;

    for (const ev of relevant) {
      // Un évènement malformé ne doit jamais faire planter le graphe (ni l'app).
      try {
        if (ev.type === 'url_discovered') {
          const id = ev.data.url;
          if (!id) continue;
          const label = ev.data.path || safePath(ev.data.url);
          const isApi = (ev.data.path || '').startsWith('/api/');
          if (!cy.getElementById(id).length) {
            cy.add({
              group: 'nodes',
              data: { id, label },
              classes: isApi ? 'api-node' : '',
            });
          }
        }

        if (ev.type === 'external_connection') {
          const id = `ext:${ev.data.host}`;
          if (!cy.getElementById(id).length) {
            cy.add({
              group: 'nodes',
              data: { id, label: ev.data.host },
              classes: 'external-node',
            });
          }
          if (targetHost) {
            const edgeId = `target->${id}`;
            const targetId = stats.started?.final_url || stats.started?.target;
            if (targetId && !cy.getElementById(edgeId).length) {
              if (!cy.getElementById(targetId).length) {
                cy.add({
                  group: 'nodes',
                  data: { id: targetId, label: targetHost },
                  classes: 'target-node',
                });
              }
              cy.add({
                group: 'edges',
                data: { id: edgeId, source: targetId, target: id },
                classes: 'external',
              });
            }
          }
        }

        if (ev.type === 'graph_edge') {
          const { source, target, relation, severity } = ev.data;
          if (!source || !target) continue;
          const isVuln = relation === 'vulnerable';
          const isApi = relation === 'api_call' || relation === 'js_discovered';
          const targetId = target;
          if (isVuln && !cy.getElementById(targetId).length) {
            cy.add({
              group: 'nodes',
              data: { id: targetId, label: target.split(':')[1] || 'vuln' },
              classes: `vuln severity-${severity || 'high'}`,
            });
          }
          const edgeId = `${source}->${targetId}`;
          // n'ajoute l'edge QUE si les deux extrémités existent (sinon Cytoscape jette)
          if (
            !cy.getElementById(edgeId).length &&
            cy.getElementById(source).length &&
            cy.getElementById(targetId).length
          ) {
            cy.add({
              group: 'edges',
              data: { id: edgeId, source, target: targetId },
              classes: [isVuln && 'vulnerable', isApi && 'api'].filter(Boolean).join(' '),
            });
          }
        }
      } catch {
        // donnée de graphe inattendue — on ignore cet évènement
      }
    }

    if (relevant.length > 0) {
      cy.layout({ name: 'cose', animate: true, animationDuration: 300, padding: 30 }).run();
    }
  }, [events, stats]);

  const nodeCount = events.filter((e) => e.type === 'url_discovered').length
    + stats.connections.length;

  return (
    <PanelChrome title="ATTACK SURFACE GRAPH" badge={nodeCount || null} noPad style={{ height: '100%' }}>
      <div ref={containerRef} className="attack-graph" />
    </PanelChrome>
  );
}

function safePath(url) {
  try { return new URL(url).pathname; } catch { return url; }
}