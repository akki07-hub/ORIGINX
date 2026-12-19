import { Link } from 'react-router'
import { Info } from 'lucide-react'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ErrorBox, Loading, PageHeader, RiskBadge } from '@/components/common'
import OriginMap from '@/components/OriginMap'
import { useApi } from '@/lib/api'
import type { MapPoint } from '@/lib/types'

export default function OriginIntel() {
  const { data, error, loading } = useApi<{ points: MapPoint[]; unmapped_ips: number; geo_configured: boolean; disclaimer: string }>('/api/origin-map')
  if (loading && !data) return <Loading />
  if (error) return <ErrorBox message={error} />
  if (!data) return null
  return (
    <>
      <PageHeader title="Origin Intelligence" subtitle="Where the sending infrastructure of your investigated emails sits on the network map." />
      <div className="mb-4 flex gap-2 rounded-lg border bg-muted/30 p-3 text-sm text-muted-foreground">
        <Info className="mt-0.5 size-4 shrink-0 text-primary" />
        <div>{data.disclaimer} VPNs, proxies, cloud hosts and compromised servers mean a location never identifies the attacker.
          {!data.geo_configured && ' No geolocation database is configured, so no IP has been geolocated. See README → Geolocation.'}
          {data.unmapped_ips > 0 && ` ${data.unmapped_ips} IP(s) could not be mapped (private, documentation-range or unknown).`}</div>
      </div>
      <OriginMap points={data.points} height={460} emptyText={data.geo_configured ? 'No public sending IPs among your investigations yet.' : 'Configure a geolocation database (README → Geolocation) to map public sending IPs.'} />
      {data.points.length > 0 && (
        <Card className="mt-4"><CardHeader><CardTitle>Located infrastructure</CardTitle></CardHeader>
          <CardContent><Table>
            <TableHeader><TableRow><TableHead>IP</TableHead><TableHead>Role</TableHead><TableHead>Location</TableHead><TableHead>Accuracy</TableHead><TableHead>Email</TableHead></TableRow></TableHeader>
            <TableBody>{data.points.map((p, i) => (
              <TableRow key={i}>
                <TableCell className="font-mono text-xs">{p.ip}</TableCell>
                <TableCell className="text-xs">{p.role === 'handoff' ? 'Sending server' : 'Candidate origin'}</TableCell>
                <TableCell className="text-xs">{[p.city, p.country].filter(Boolean).join(', ') || '—'}</TableCell>
                <TableCell className="text-xs">{p.accuracy_radius_km ? `±${p.accuracy_radius_km} km` : '—'}</TableCell>
                <TableCell className="max-w-72 truncate text-xs"><RiskBadge level={p.risk_level} className="mr-2" />
                  <Link className="hover:text-primary" to={`/investigations/${p.investigation_id}?tab=origin`}>{p.subject || p.investigation_id}</Link></TableCell>
              </TableRow>))}</TableBody>
          </Table></CardContent></Card>
      )}
    </>
  )
}
