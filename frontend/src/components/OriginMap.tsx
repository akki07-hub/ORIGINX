import { useEffect } from 'react'
import { Circle, CircleMarker, MapContainer, Popup, TileLayer, useMap } from 'react-leaflet'
import { Link } from 'react-router'
import { MapPinOff } from 'lucide-react'
import { RISK_HEX } from '@/lib/format'
import type { MapPoint } from '@/lib/types'

// MapContainer only reads `center` on first render, so re-frame the map whenever the points change
// (e.g. navigating from one investigation to another).
function FitToPoints({ points }: { points: MapPoint[] }) {
  const map = useMap()
  const key = points.map((p) => `${p.lat},${p.lon}`).join('|')
  useEffect(() => {
    if (points.length === 1) map.setView([points[0].lat, points[0].lon], 5)
    else if (points.length > 1) map.fitBounds(points.map((p) => [p.lat, p.lon] as [number, number]), { padding: [40, 40], maxZoom: 6 })
  }, [key]) // eslint-disable-line react-hooks/exhaustive-deps
  return null
}

export default function OriginMap({ points, height = 360, emptyText }: { points: MapPoint[]; height?: number; emptyText: string }) {
  if (!points.length) {
    return (
      <div style={{ height }} className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed text-center text-sm text-muted-foreground">
        <MapPinOff className="size-6" /><div className="max-w-sm">{emptyText}</div>
      </div>
    )
  }
  const center: [number, number] = points.length === 1 ? [points[0].lat, points[0].lon] : [25, 10]
  return (
    <div style={{ height }} className="overflow-hidden rounded-lg border [&_.leaflet-tile-pane]:[filter:invert(1)_hue-rotate(180deg)_brightness(0.85)_contrast(0.9)]">
      <MapContainer center={center} zoom={points.length === 1 ? 5 : 2} scrollWheelZoom={false} style={{ height: '100%' }} worldCopyJump>
        {/* shortcut: credits DB-IP (CC BY 4.0, required); change if you switch to MaxMind GeoLite2 */}
        <TileLayer attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors | <a href="https://db-ip.com">IP Geolocation by DB-IP</a>'
          url="https://tile.openstreetmap.org/{z}/{x}/{y}.png" />
        <FitToPoints points={points} />
        {points.map((p, i) => {
          const color = p.risk_level ? RISK_HEX[p.risk_level] : p.role === 'handoff' ? '#0ea5c4' : '#e8692a'
          return (
            <span key={`${p.ip}-${i}`}>
              {p.accuracy_radius_km && <Circle center={[p.lat, p.lon]} radius={p.accuracy_radius_km * 1000}
                pathOptions={{ color, weight: 1, opacity: 0.4, fillOpacity: 0.06 }} />}
              <CircleMarker center={[p.lat, p.lon]} radius={7} pathOptions={{ color: '#0b1220', weight: 2, fillColor: color, fillOpacity: 0.95 }}>
                <Popup>
                  <div className="space-y-0.5 text-xs">
                    <div className="font-mono font-semibold">{p.ip}</div>
                    <div>{[p.city, p.country].filter(Boolean).join(', ') || 'Location unknown'}</div>
                    <div>{p.role === 'handoff' ? 'Sending server (seen by receiver)' : 'Candidate origin (unverified)'}</div>
                    {p.accuracy_radius_km && <div>Accuracy ±{p.accuracy_radius_km} km</div>}
                    {p.investigation_id && <Link to={`/investigations/${p.investigation_id}`}>{p.subject || p.investigation_id}</Link>}
                  </div>
                </Popup>
              </CircleMarker>
            </span>
          )
        })}
      </MapContainer>
    </div>
  )
}
