// This link is intentionally a stable public source-offer tag rather than a
// deployment setting. It must remain available to every person using the
// modified signing host and carries no user, document, or runtime data.
export const SOURCE_OFFER_URL =
  'https://github.com/MiLlavePR/millave-documenso-source/tree/documenso-v2.23.1-millave.1';

export const SourceOfferBanner = ({ lang }: { lang?: string }) => (
  <div className="border-b bg-background px-4 py-1 text-center text-muted-foreground text-xs">
    <span>
      © 2026 Tu Llave PR LLC.{' '}
      {lang === 'es'
        ? 'Las modificaciones de Mi Llave se ofrecen bajo la licencia GNU AGPL v3, sin garantía.'
        : "Mi Llave's modifications are provided under GNU AGPL v3, without warranty."}{' '}
    </span>
    <a
      href={SOURCE_OFFER_URL}
      target="_blank"
      rel="noopener noreferrer"
      referrerPolicy="no-referrer"
      className="underline underline-offset-2 hover:text-foreground"
    >
      {lang === 'es' ? 'Ver código fuente y licencia' : 'View source and license'}
    </a>
  </div>
);
