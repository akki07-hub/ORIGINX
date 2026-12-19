import { Link } from 'react-router'
import { toast } from 'sonner'
import { FileDown, FileText } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Empty, ErrorBox, Loading, PageHeader, RiskBadge } from '@/components/common'
import { downloadReport, useApi } from '@/lib/api'
import { fmtBytes, fmtDate } from '@/lib/format'
import type { Report } from '@/lib/types'

export default function Reports() {
  const { data, error, loading } = useApi<Report[]>('/api/reports')
  if (loading && !data) return <Loading />
  if (error) return <ErrorBox message={error} />
  return (
    <>
      <PageHeader title="Forensic Reports" subtitle="PDF reports generated from stored investigation results. Each file is hashed when it is created." />
      {!data?.length ? (
        <Empty title="No reports yet" icon={<FileText className="size-8" />}>Open any investigation and choose <b>Download PDF report</b>.</Empty>
      ) : (
        <Card size="sm"><CardContent>
          <Table><TableHeader><TableRow><TableHead>Report</TableHead><TableHead>Investigation</TableHead><TableHead>Risk</TableHead><TableHead>SHA-256</TableHead><TableHead>Generated</TableHead><TableHead /></TableRow></TableHeader>
            <TableBody>{data.map((r) => (
              <TableRow key={r.id}>
                <TableCell className="font-mono text-xs">{r.id}<div className="text-muted-foreground">{fmtBytes(r.size)}</div></TableCell>
                <TableCell className="max-w-64"><Link className="block truncate hover:text-primary" to={`/investigations/${r.investigation_id}`}>{r.subject || r.investigation_id}</Link></TableCell>
                <TableCell><RiskBadge level={r.risk_level} /></TableCell>
                <TableCell className="font-mono text-[11px]" title={r.sha256}>{r.sha256.slice(0, 20)}…</TableCell>
                <TableCell className="text-xs text-muted-foreground">{fmtDate(r.created_at)}</TableCell>
                <TableCell className="text-right"><Button size="sm" variant="outline" onClick={() => downloadReport(r.id).catch((e) => toast.error(e.message))}><FileDown />Download</Button></TableCell>
              </TableRow>))}</TableBody></Table>
        </CardContent></Card>
      )}
    </>
  )
}
