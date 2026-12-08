import type { AttachmentMode } from '@akasecurity/schema';

// A picture of what an attached machine sends: the sources whose activity is
// forwarded, what stays on the machine, and the policy pull and device report
// every attached machine makes. The moving dashes show the direction of each
// exchange; they stand still for a reader who asks for reduced motion.

export interface ForwardingFlowDiagramProps {
  mode: AttachmentMode;
}

interface Source {
  label: string;
  sub: string;
  sent: boolean;
}

const SOURCES: Record<AttachmentMode, readonly Source[]> = {
  scoped: [
    { label: 'Enrolled repositories', sub: 'aka enroll', sent: true },
    { label: 'Enrolled accounts', sub: 'aka enroll --account', sent: true },
    { label: 'Work subscriptions', sub: 'Claude Code and Codex', sent: true },
    { label: 'Everything else', sub: 'stays on this machine', sent: false },
  ],
  machine: [
    { label: 'All activity', sub: 'from anywhere on this machine', sent: true },
    { label: 'Scans from this dashboard', sub: 'the Data Shares register', sent: true },
  ],
};

const DESCRIPTION: Record<AttachmentMode, string> = {
  scoped:
    'Activity from enrolled repositories, enrolled accounts and work subscriptions flows to the ' +
    'deployment; everything else stays on this machine. The machine also pulls policy and ' +
    'sends a device report.',
  machine:
    'Activity from anywhere on this machine flows to the deployment. The machine also pulls ' +
    'policy and sends a device report.',
};

const STYLE = `
.aka-flow-line { fill: none; stroke-width: 1.75; stroke-dasharray: 5 7; animation: aka-flow-dash 1.4s linear infinite; }
.aka-flow-back { animation-direction: reverse; }
.aka-flow-held { animation: aka-flow-pulse 2.4s ease-in-out infinite; }
@keyframes aka-flow-dash { to { stroke-dashoffset: -24; } }
@keyframes aka-flow-pulse { 50% { opacity: 0.55; } }
@media (prefers-reduced-motion: reduce) {
  .aka-flow-line, .aka-flow-held { animation: none; }
}
`;

const WIDTH = 520;
const MACHINE = { x: 8, y: 8, w: 210 };
const DEPLOYMENT = { x: 362, w: 150 };
const ROW = 50;
const ROW_TOP = 46;
const PILL_H = 38;

export function ForwardingFlowDiagram({ mode }: ForwardingFlowDiagramProps) {
  const sources = SOURCES[mode];
  const rowsBottom = ROW_TOP + sources.length * ROW;
  const exchangeTop = rowsBottom + 10;
  const height = exchangeTop + 2 * 34 + 18;
  const machineH = height - 16;
  const deploymentY = ROW_TOP - 8;
  const deploymentH = rowsBottom - deploymentY - 12;
  const deploymentMid = deploymentY + deploymentH / 2;
  const pillRight = MACHINE.x + MACHINE.w - 12;
  const exchanges = [
    { label: 'Policy pull', sub: 'at most every 15 minutes', back: true },
    { label: 'Device report', sub: 'at most hourly', back: false },
  ];

  return (
    <svg
      viewBox={`0 0 ${String(WIDTH)} ${String(height)}`}
      role="img"
      aria-label={DESCRIPTION[mode]}
      className="h-auto w-full"
      data-slot="connection-flow"
      fontFamily="inherit"
    >
      <style>{STYLE}</style>

      {/* This machine */}
      <rect
        x={MACHINE.x}
        y={MACHINE.y}
        width={MACHINE.w}
        height={machineH}
        rx={12}
        fill="var(--color-surface-2)"
        stroke="var(--color-border)"
      />
      <text
        x={MACHINE.x + 14}
        y={MACHINE.y + 22}
        fontSize={12}
        fontWeight={600}
        fill="var(--color-text)"
      >
        This machine
      </text>

      {/* The deployment */}
      <rect
        x={DEPLOYMENT.x}
        y={deploymentY}
        width={DEPLOYMENT.w}
        height={deploymentH}
        rx={12}
        fill="var(--color-primary-tint)"
        stroke="var(--color-primary)"
      />
      <text
        x={DEPLOYMENT.x + DEPLOYMENT.w / 2}
        y={deploymentMid - 4}
        textAnchor="middle"
        fontSize={12}
        fontWeight={600}
        fill="var(--color-primary)"
      >
        Your organization’s
      </text>
      <text
        x={DEPLOYMENT.x + DEPLOYMENT.w / 2}
        y={deploymentMid + 12}
        textAnchor="middle"
        fontSize={12}
        fontWeight={600}
        fill="var(--color-primary)"
      >
        deployment
      </text>

      {sources.map((source, index) => {
        const y = ROW_TOP + index * ROW;
        const mid = y + PILL_H / 2;
        const target = deploymentMid - ((sources.length - 1) / 2 - index) * 14;
        return (
          <g key={source.label}>
            <rect
              x={MACHINE.x + 12}
              y={y}
              width={MACHINE.w - 24}
              height={PILL_H}
              rx={8}
              fill={source.sent ? 'var(--color-ok-fill)' : 'var(--color-surface)'}
              stroke={source.sent ? 'var(--color-ok)' : 'var(--color-border-strong)'}
              strokeDasharray={source.sent ? undefined : '3 3'}
              className={source.sent ? undefined : 'aka-flow-held'}
            />
            <text
              x={MACHINE.x + 24}
              y={y + 16}
              fontSize={11.5}
              fontWeight={500}
              fill={source.sent ? 'var(--color-ok-ink)' : 'var(--color-text-2)'}
            >
              {source.label}
            </text>
            <text x={MACHINE.x + 24} y={y + 30} fontSize={10} fill="var(--color-text-3)">
              {source.sub}
            </text>
            {source.sent ? (
              <path
                className="aka-flow-line"
                stroke="var(--color-ok)"
                d={`M ${String(pillRight)} ${String(mid)} C ${String(pillRight + 80)} ${String(mid)}, ${String(DEPLOYMENT.x - 80)} ${String(target)}, ${String(DEPLOYMENT.x)} ${String(target)}`}
              />
            ) : (
              <g>
                <line
                  x1={pillRight + 8}
                  y1={mid}
                  x2={pillRight + 34}
                  y2={mid}
                  stroke="var(--color-text-3)"
                  strokeWidth={1.75}
                />
                <line
                  x1={pillRight + 34}
                  y1={mid - 7}
                  x2={pillRight + 34}
                  y2={mid + 7}
                  stroke="var(--color-text-3)"
                  strokeWidth={1.75}
                />
                <text x={pillRight + 42} y={mid + 4} fontSize={10} fill="var(--color-text-3)">
                  not sent
                </text>
              </g>
            )}
          </g>
        );
      })}

      {/* Made whenever a session starts, whatever the mode. */}
      {exchanges.map((exchange, index) => {
        const y = exchangeTop + index * 34 + 12;
        const turn = DEPLOYMENT.x + 28 + index * 32;
        return (
          <g key={exchange.label}>
            <path
              className={exchange.back ? 'aka-flow-line aka-flow-back' : 'aka-flow-line'}
              stroke="var(--color-primary)"
              d={`M ${String(pillRight)} ${String(y)} L ${String(turn - 10)} ${String(y)} Q ${String(turn)} ${String(y)} ${String(turn)} ${String(y - 10)} L ${String(turn)} ${String(deploymentY + deploymentH)}`}
            />
            <text
              x={(pillRight + DEPLOYMENT.x) / 2}
              y={y - 5}
              textAnchor="middle"
              fontSize={10.5}
              fontWeight={500}
              fill="var(--color-text-2)"
            >
              {exchange.back ? '← ' : ''}
              {exchange.label}
              {exchange.back ? '' : ' →'}
            </text>
            <text
              x={(pillRight + DEPLOYMENT.x) / 2}
              y={y + 13}
              textAnchor="middle"
              fontSize={9.5}
              fill="var(--color-text-3)"
            >
              {exchange.sub}
            </text>
            <text x={MACHINE.x + 24} y={y + 4} fontSize={10.5} fill="var(--color-text-2)">
              {index === 0 ? 'On every session start' : ''}
            </text>
          </g>
        );
      })}
    </svg>
  );
}
