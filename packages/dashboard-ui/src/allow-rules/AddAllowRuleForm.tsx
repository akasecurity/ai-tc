'use client';
import type { AllowRuleKind, IdentityAttribute } from '@akasecurity/schema';
import { IdentityAttribute as IdentityAttributeSchema } from '@akasecurity/schema';
import {
  Button,
  Input,
  SegmentedControl,
  SegmentedControlItem,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@akasecurity/ui-kit';
import type { ReactNode } from 'react';
import { useState } from 'react';

import type { PathRuleCategory } from './meta.ts';
import {
  ALLOW_RULE_KIND_LABEL,
  ALLOW_RULE_KINDS,
  IDENTITY_ATTRIBUTE_LABEL,
  PATH_RULE_CATEGORIES,
  PATH_RULE_CATEGORY_LABEL,
} from './meta.ts';

interface SubmissionCommon {
  reason: string;
  /** Present when the rule is limited to one repository. */
  repo?: string;
}

/** What the form hands its host. The server builds the matcher from it. */
export type AddAllowRuleSubmission =
  | (SubmissionCommon & { kind: 'identity'; attribute: IdentityAttribute; value: string })
  | (SubmissionCommon & { kind: 'email-domain'; domain: string })
  | (SubmissionCommon & {
      kind: 'path';
      glob: string;
      category: PathRuleCategory;
      ruleId?: string;
    });

export interface AddAllowRuleFormProps {
  onSubmit: (submission: AddAllowRuleSubmission) => void;
  busy?: boolean;
  /** The server's refusal, shown as given. */
  error?: string | null;
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <div className="mb-1.5 text-label font-semibold uppercase tracking-wider text-text-3">
        {label}
      </div>
      {children}
    </div>
  );
}

/**
 * Write an allow rule, the web twin of `aka allow me | domain | path`. An
 * identity value is sent once to the server, which stores only keyed
 * fingerprints and a masked preview.
 */
export function AddAllowRuleForm({ onSubmit, busy, error }: AddAllowRuleFormProps) {
  const [kind, setKind] = useState<AllowRuleKind>('identity');
  const [attribute, setAttribute] = useState<IdentityAttribute>('email');
  const [value, setValue] = useState('');
  const [domain, setDomain] = useState('');
  const [glob, setGlob] = useState('');
  const [category, setCategory] = useState<PathRuleCategory>('pii');
  const [ruleId, setRuleId] = useState('');
  const [repo, setRepo] = useState('');
  const [reason, setReason] = useState('');

  const target = kind === 'identity' ? value : kind === 'email-domain' ? domain : glob;
  const ready = target.trim() !== '' && reason.trim() !== '';

  const submit = () => {
    const common: SubmissionCommon = {
      reason: reason.trim(),
      ...(repo.trim() !== '' ? { repo: repo.trim() } : {}),
    };
    switch (kind) {
      case 'identity':
        onSubmit({ ...common, kind, attribute, value });
        return;
      case 'email-domain':
        onSubmit({ ...common, kind, domain: domain.trim() });
        return;
      case 'path':
        onSubmit({
          ...common,
          kind,
          glob: glob.trim(),
          category,
          ...(ruleId.trim() !== '' ? { ruleId: ruleId.trim() } : {}),
        });
        return;
    }
  };

  return (
    <div className="flex max-w-xl flex-col gap-4 rounded-xl border border-border bg-surface p-5">
      <Field label="What to allow">
        <SegmentedControl
          value={kind}
          onValueChange={(next: string) => {
            const picked = ALLOW_RULE_KINDS.find((k) => k === next);
            if (picked) setKind(picked);
          }}
        >
          {ALLOW_RULE_KINDS.map((k) => (
            <SegmentedControlItem key={k} value={k}>
              {ALLOW_RULE_KIND_LABEL[k]}
            </SegmentedControlItem>
          ))}
        </SegmentedControl>
      </Field>

      {kind === 'identity' && (
        <>
          <Field label="Attribute">
            <Select
              value={attribute}
              onValueChange={(next) => {
                const parsed = IdentityAttributeSchema.safeParse(next);
                if (parsed.success) setAttribute(parsed.data);
              }}
            >
              <SelectTrigger aria-label="Attribute">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {IdentityAttributeSchema.options.map((a) => (
                  <SelectItem key={a} value={a}>
                    {IDENTITY_ATTRIBUTE_LABEL[a]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          <Field label={`Your ${IDENTITY_ATTRIBUTE_LABEL[attribute].toLowerCase()}`}>
            <Input
              type="password"
              autoComplete="off"
              value={value}
              onChange={(e) => {
                setValue(e.target.value);
              }}
              placeholder="Stored only as keyed fingerprints and a masked preview"
              aria-label="Value"
            />
          </Field>
        </>
      )}

      {kind === 'email-domain' && (
        <Field label="Email domain">
          <Input
            value={domain}
            onChange={(e) => {
              setDomain(e.target.value);
            }}
            placeholder="example.com — every address at it and its subdomains"
            aria-label="Email domain"
            className="font-mono"
          />
        </Field>
      )}

      {kind === 'path' && (
        <>
          <Field label="Path glob">
            <Input
              value={glob}
              onChange={(e) => {
                setGlob(e.target.value);
              }}
              placeholder="test/fixtures/**"
              aria-label="Path glob"
              className="font-mono"
            />
          </Field>
          <Field label="Category">
            <SegmentedControl
              value={category}
              onValueChange={(next: string) => {
                const picked = PATH_RULE_CATEGORIES.find((c) => c === next);
                if (picked) setCategory(picked);
              }}
            >
              {PATH_RULE_CATEGORIES.map((c) => (
                <SegmentedControlItem key={c} value={c}>
                  {PATH_RULE_CATEGORY_LABEL[c]}
                </SegmentedControlItem>
              ))}
            </SegmentedControl>
          </Field>
          <Field label="Only this detection rule (optional)">
            <Input
              value={ruleId}
              onChange={(e) => {
                setRuleId(e.target.value);
              }}
              placeholder="Leave empty to cover every rule in the category"
              aria-label="Detection rule"
              className="font-mono"
            />
          </Field>
        </>
      )}

      <Field
        label={
          kind === 'path' && category === 'secret'
            ? 'Only in repository (required for secrets)'
            : 'Only in repository (optional)'
        }
      >
        <Input
          value={repo}
          onChange={(e) => {
            setRepo(e.target.value);
          }}
          placeholder={
            kind === 'path' && category === 'secret'
              ? 'Required for a path rule over secrets'
              : 'github.com/acme/payments — empty applies in every repository'
          }
          aria-label="Repository"
          className="font-mono"
        />
      </Field>

      <Field label="Reason (required — the audit trail)">
        <Input
          value={reason}
          onChange={(e) => {
            setReason(e.target.value);
          }}
          placeholder="Why this may pass"
          aria-label="Reason"
        />
      </Field>

      {error && (
        <p role="alert" className="text-xs text-sev-critical-ink">
          {error}
        </p>
      )}

      <div>
        <Button variant="solid" tone="primary" size="sm" disabled={!ready || busy} onClick={submit}>
          {busy ? 'Saving…' : 'Add allow rule'}
        </Button>
      </div>
    </div>
  );
}
