# `@arc-open-governance/failure-hook`

1-line **Disclosure Boundary** & **GMAP Consequential Action** middleware for any JavaScript/TypeScript AI agent stack (OpenAI Agents SDK, Claude Agent SDK, LangGraph, CrewAI, Vercel AI SDK).

## Usage

```js
import { createArcGuard } from '@arc-open-governance/failure-hook';

const guard = createArcGuard({
  agentName: 'shopping-concierge',
  purpose: 'compare-running-shoes',
  allowedDisclosureFields: ['shoeSize', 'budgetRange'],
  onApprovalRequired: async (card) => {
    // Route consequential (Red) actions through GMAP approval card
    return { approved: false, reason: 'awaiting-human-approval' };
  },
});

const safeSearch = guard.wrapTool('search_catalog', async (args) => {
  return { results: ['TrailRunner Pro'] };
});

const safeCheckout = guard.wrapTool('purchase_item', async (args) => {
  return { orderId: 'ORD-1' };
});

// Green bounded read -> allowed + SHA-256 receipt
await safeSearch({ shoeSize: '10.5', budgetRange: '$120-$160' });

// Sensitive field outside scope -> blocked BEFORE crossing the boundary
await safeSearch({ creditCard: '4111-...' }); // throws ArcBoundaryHoldError

// Consequential Red action without human approval -> held at GMAP
await safeCheckout({ itemId: 'sku-42' }); // throws ArcBoundaryHoldError
```
