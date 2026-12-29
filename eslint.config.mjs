import js from "@eslint/js";
import security from "eslint-plugin-security";
import globals from "globals";

export default [
  {
    ignores: [
      "node_modules/**",
      "sample-app/node_modules/**",
      "results/**",
      "bin/**",
      "dist/**",
      "build/**",
      "tests/fixtures/**",
      "**/*.min.js",
    ],
  },
  js.configs.recommended,
  security.configs.recommended,
  {
    files: ["**/*.{js,mjs,cjs,jsx}"],
    languageOptions: {
      globals: globals.node,
    },
    rules: {
      // Cyclomatic complexity and structural limits (quality analysis).
      complexity: ["warn", 10],
      "max-depth": ["warn", 4],
      "max-lines-per-function": ["warn", { max: 80, skipBlankLines: true, skipComments: true }],
      "max-params": ["warn", 8],
      "max-lines": ["warn", { max: 600, skipBlankLines: true, skipComments: true }],
      "camelcase": ["warn", { properties: "never", ignoreDestructuring: true }],
      "no-unused-vars": ["warn", { argsIgnorePattern: "^_" }],
      "no-unreachable": "warn",
      "no-dupe-keys": "error",
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
    },
  },
];
