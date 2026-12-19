import { useEffect, useRef, useState, type ReactNode } from 'react'
import { cn } from '@/lib/utils'

/** Fades a block in the first time it scrolls into view. */
export function Reveal({ children, className, delay = 0 }: { children: ReactNode; className?: string; delay?: number }) {
  const ref = useRef<HTMLDivElement>(null)
  const [shown, setShown] = useState(false)
  useEffect(() => {
    const el = ref.current
    if (!el) return
    const io = new IntersectionObserver(([e]) => { if (e.isIntersecting) { setShown(true); io.disconnect() } }, { threshold: 0.12 })
    io.observe(el)
    return () => io.disconnect()
  }, [])
  return (
    <div ref={ref} data-shown={shown || undefined} className={cn('ox-reveal', className)} style={{ transitionDelay: `${delay}ms` }}>
      {children}
    </div>
  )
}

// Envelope -> receiving server -> relay -> origin. The trail is the product, so it is the hero.
const HOPS = [
  { x: 262, y: 74, label: 'Receiving server', delay: 1.3 },
  { x: 348, y: 196, label: 'Relay', delay: 1.9 },
  { x: 442, y: 98, label: 'Sending server', delay: 2.5 },
]

export function TraceScene({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 540 290" className={cn('w-full', className)} role="img"
      aria-label="An email is scanned, then traced hop by hop back to the server it came from">
      <defs>
        <linearGradient id="ox-trail" x1="0" x2="1">
          <stop offset="0" stopColor="var(--ion)" />
          <stop offset="1" stopColor="var(--plasma)" />
        </linearGradient>
        <linearGradient id="ox-beam" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="var(--ion)" stopOpacity="0" />
          <stop offset="0.8" stopColor="var(--ion)" stopOpacity="0.35" />
          <stop offset="1" stopColor="var(--ion)" stopOpacity="0.9" />
        </linearGradient>
        <clipPath id="ox-env"><rect x="34" y="92" width="150" height="104" rx="10" /></clipPath>
      </defs>

      {/* envelope */}
      <g style={{ animation: 'ox-float 6s ease-in-out infinite' }}>
        <rect x="34" y="92" width="150" height="104" rx="10" fill="var(--hull)" stroke="url(#ox-trail)" strokeWidth="2" />
        <path d="M38 98 L109 150 L180 98" fill="none" stroke="var(--ion)" strokeWidth="2" strokeLinejoin="round" />
        {[160, 172, 184].map((y, i) => (
          <line key={y} x1="52" x2={140 - i * 22} y1={y} y2={y} stroke="var(--muted-foreground)" strokeOpacity="0.5" strokeWidth="3" strokeLinecap="round" />
        ))}
        <g clipPath="url(#ox-env)">
          <rect x="34" y="60" width="150" height="40" fill="url(#ox-beam)"
            style={{ animation: 'ox-scan 1.4s ease-in-out 0.2s 2 both', transformBox: 'fill-box' }} />
        </g>
      </g>

      {/* the trail */}
      <path d="M184 144 C222 144 228 74 262 74 S322 196 348 196 S410 98 442 98 S486 214 498 222"
        fill="none" stroke="url(#ox-trail)" strokeWidth="2.5" strokeLinecap="round" pathLength={1}
        strokeDasharray="1" strokeDashoffset="1" style={{ animation: 'ox-trace 2.6s cubic-bezier(.4,0,.2,1) 0.9s forwards' }} />

      {HOPS.map((h) => (
        <g key={h.label} style={{ animation: `ox-pop .5s ease-out ${h.delay}s both`, transformBox: 'fill-box', transformOrigin: 'center' }}>
          <circle cx={h.x} cy={h.y} r="9" fill="var(--void)" stroke="var(--ion)" strokeWidth="2" />
          <circle cx={h.x} cy={h.y} r="3" fill="var(--ion)" />
          <text x={h.x} y={h.y - 16} textAnchor="middle" fontSize="11" fill="var(--muted-foreground)">{h.label}</text>
        </g>
      ))}

      {/* origin pin */}
      <g style={{ animation: 'ox-pop .6s ease-out 3.3s both', transformBox: 'fill-box', transformOrigin: 'center' }}>
        <circle cx="498" cy="222" r="7" fill="var(--flare)" style={{ animation: 'ox-ping 2.2s ease-out 3.6s infinite', transformBox: 'fill-box', transformOrigin: 'center' }} />
        <circle cx="498" cy="222" r="7" fill="var(--flare)" />
        <text x="498" y="252" textAnchor="middle" fontSize="12" fontWeight="600" fill="var(--flare)">Origin</text>
      </g>
    </svg>
  )
}

/** Shown while an email is being investigated: a magnifier sweeping over the message. */
export function ScanLoader({ label }: { label: string }) {
  return (
    <div className="flex items-center gap-4" role="status" aria-live="polite">
      <svg viewBox="0 0 96 64" className="h-14 w-20 shrink-0" aria-hidden>
        <rect x="8" y="10" width="64" height="44" rx="6" fill="var(--hull)" stroke="var(--ion)" strokeOpacity="0.5" />
        <path d="M10 13 L40 34 L70 13" fill="none" stroke="var(--ion)" strokeOpacity="0.5" strokeWidth="1.5" />
        {[40, 46].map((y, i) => (
          <line key={y} x1="18" x2={58 - i * 12} y1={y} y2={y} stroke="var(--muted-foreground)" strokeWidth="2.5" strokeLinecap="round"
            style={{ animation: `ox-line 1.2s ease-in-out ${i * 0.3}s infinite` }} />
        ))}
        <g style={{ animation: 'ox-sweep 2.4s ease-in-out infinite', transformBox: 'view-box', transformOrigin: '48px 32px' }}>
          <circle cx="50" cy="28" r="13" fill="rgb(56 225 255 / 12%)" stroke="var(--ion)" strokeWidth="3" />
          <line x1="59" y1="38" x2="72" y2="52" stroke="var(--ion)" strokeWidth="4" strokeLinecap="round" />
        </g>
      </svg>
      <div className="text-sm">
        <div className="font-medium text-foreground">Investigating…</div>
        <div className="text-muted-foreground">{label}</div>
      </div>
    </div>
  )
}
