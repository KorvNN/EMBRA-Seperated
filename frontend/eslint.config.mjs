import { defineConfig, globalIgnores } from "eslint/config"
import nextVitals from "eslint-config-next/core-web-vitals"
import nextTypeScript from "eslint-config-next/typescript"

export default defineConfig([
  ...nextVitals,
  ...nextTypeScript,
  {
    rules: {
      // Panel browser hydration, polling ve pause edilmiş snapshot'ları effect
      // içinde bilinçli olarak senkronize eder. Bu desenler dış veri kaynağıyla
      // senkronizasyondur; kuralın önerdiği türetilmiş-state vakası değildir.
      "react-hooks/set-state-in-effect": "off",
    },
  },
  globalIgnores([".next/**", "out/**", "next-env.d.ts"]),
])
