interface BrandLogoProps {
  variant?: 'light' | 'dark';
  size?: 'sm' | 'md' | 'lg';
  subtitle?: string;
}

export function BrandLogo({ variant = 'light', size = 'md', subtitle }: BrandLogoProps) {
  const iconPx = size === 'lg' ? 46 : size === 'sm' ? 30 : 36;
  const titleSize = size === 'lg' ? '1.35rem' : size === 'sm' ? '0.98rem' : '1.12rem';
  const textColor = variant === 'dark' ? '#ffffff' : '#0b1b3b';
  const subColor = variant === 'dark' ? '#94a3b8' : '#64748b';

  return (
    <div style={{ display: 'inline-flex', alignItems: 'center', gap: 11 }}>
      <img
        src="/leo-connect-icon.png"
        width={iconPx}
        height={iconPx}
        alt="Leo Connect Lion emblem"
        style={{
          flexShrink: 0,
          borderRadius: Math.round(iconPx * 0.22),
          display: 'block'
        }}
      />
      <div style={{ lineHeight: 1.15 }}>
        <div style={{ fontWeight: 800, fontSize: titleSize, color: textColor, letterSpacing: '-0.02em' }}>
          LEO CONNECT
        </div>
        {subtitle && (
          <div style={{ fontSize: '0.73rem', color: subColor, fontWeight: 500, marginTop: 2 }}>
            {subtitle}
          </div>
        )}
      </div>
    </div>
  );
}
