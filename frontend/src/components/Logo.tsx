export function Logo({ size = 34 }: { size?: number }) {
  return (
    <svg
      className="brand-mark"
      width={size}
      height={size}
      viewBox="0 0 40 40"
      fill="none"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="brandGold" x1="7" y1="4" x2="33" y2="36" gradientUnits="userSpaceOnUse">
          <stop stopColor="#F3D28A" />
          <stop offset="1" stopColor="#A8792F" />
        </linearGradient>
      </defs>
      <path
        d="M20 3.5 33.5 8v10.2c0 8.1-5.2 14.3-13.5 18.3C11.7 32.5 6.5 26.3 6.5 18.2V8L20 3.5Z"
        stroke="url(#brandGold)"
        strokeWidth="1.4"
        fill="#17140F"
      />
      <path d="m12.5 24.5 4.6-11 2.9 6.1 2.9-6.1 4.6 11" stroke="url(#brandGold)" strokeWidth="2" />
      <circle cx="20" cy="22.5" r="1.6" fill="#F3D28A" />
    </svg>
  );
}
