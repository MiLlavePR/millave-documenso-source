import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { SOURCE_OFFER_URL, SourceOfferBanner } from './source-offer-banner';

describe('SourceOfferBanner', () => {
  it('provides the AGPL notice, source offer, and no-referrer protection without exposing signing paths', () => {
    const markup = renderToStaticMarkup(<SourceOfferBanner lang="en" />);
    const spanish = renderToStaticMarkup(<SourceOfferBanner lang="es" />);
    expect(spanish).toContain('GNU AGPL v3, sin garantía.');
    expect(spanish).toContain('Ver código fuente y licencia');
    expect(spanish).toContain(SOURCE_OFFER_URL);
    expect(markup).toContain('© 2026 Tu Llave PR LLC.');
    expect(markup).toContain('Mi Llave&#x27;s modifications are provided under GNU AGPL v3');
    expect(markup).toContain('GNU AGPL v3');
    expect(markup).toContain('without warranty');
    expect(markup).toContain('>View source and license</a>');
    expect(SOURCE_OFFER_URL).toBe(
      'https://github.com/MiLlavePR/millave-documenso-source/tree/documenso-v2.23.1-millave.1',
    );
    expect(markup).toContain(
      'href="https://github.com/MiLlavePR/millave-documenso-source/tree/documenso-v2.23.1-millave.1"',
    );
    expect(markup).toContain('target="_blank"');
    expect(markup).toContain('rel="noopener noreferrer"');
    expect(markup).toContain('referrerPolicy="no-referrer"');
    expect(markup).not.toContain('/sign/');
  });
});
