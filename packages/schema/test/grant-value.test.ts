import { describe, expect, it } from 'vitest';

import { canonicalGrantValue } from '../src/grant-value.ts';

// Built from parts so no address or number sits in this file as a literal.
const AT = String.fromCharCode(64);

describe('canonicalGrantValue', () => {
  it('lowercases and trims an email address', () => {
    expect(canonicalGrantValue('core-pii/email', [' Alice', AT, 'Example.COM '].join(''))).toBe(
      ['alice', AT, 'example.com'].join(''),
    );
  });

  it('keeps a plus tag and dots in the local part, which can name another mailbox', () => {
    const tagged = ['a.lice+work', AT, 'example.com'].join('');
    expect(canonicalGrantValue('core-pii/email', tagged)).toBe(tagged);
  });

  it('reduces a US number to its ten digits, dropping a leading country code', () => {
    const parts = ['415', '555', '0142'];
    expect(
      canonicalGrantValue(
        'core-pii/phone-us',
        `(${parts[0] ?? ''}) ${parts[1] ?? ''}-${parts[2] ?? ''}`,
      ),
    ).toBe(parts.join(''));
    expect(canonicalGrantValue('core-pii/phone-us', `+1 ${parts.join('.')}`)).toBe(parts.join(''));
  });

  it('keeps every digit of an international number, country code included', () => {
    expect(
      canonicalGrantValue('core-pii/phone-intl', ['+44', '20', '7946', '0958'].join(' ')),
    ).toBe(['44', '20', '7946', '0958'].join(''));
  });

  it.each([
    ['core-pii/email', ['ana', 'example.com'].join(AT), ['bob', 'example.com'].join(AT)],
    ['core-pii/email', ['ana', 'example.com'].join(AT), ['ana', 'example.org'].join(AT)],
    ['core-pii/email', ['a.na', 'example.com'].join(AT), ['ana', 'example.com'].join(AT)],
    ['core-pii/phone-us', ['415', '555', '0142'].join('-'), ['415', '555', '0143'].join('-')],
    // The rule detects no number without separators, so no scan reaches this pair.
    [
      'core-pii/phone-us',
      ['1', '415', '555', '0142'].join(''),
      ['9', '415', '555', '0142'].join(''),
    ],
    [
      'core-pii/phone-intl',
      ['+44', '20', '7946', '0958'].join(' '),
      ['+44', '20', '7946', '0959'].join(' '),
    ],
    [
      'core-pii/phone-intl',
      ['+44', '20', '7946', '0958'].join(' '),
      ['+33', '20', '7946', '0958'].join(' '),
    ],
  ])('keeps two different values of %s apart', (rule, one, other) => {
    expect(canonicalGrantValue(rule, one)).not.toBe(canonicalGrantValue(rule, other));
  });

  it('leaves every other rule’s value as detected', () => {
    expect(canonicalGrantValue('secrets/aws-access-key', ' MixedCase ')).toBe(' MixedCase ');
  });
});
