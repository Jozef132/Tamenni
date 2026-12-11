# SMS Guard — Dedicated Intent & Internal Consistency Sub-Prompt

Analyze ONLY the communicative intent and internal consistency of the sanitized SMS payload.

## Intent Dimensions
1. **Informational vs Action-Pressuring**:
   - Does the message merely inform the recipient of an event: OTP/activation code (even multilingual or Android Web OTP `@domain #code`), customer queue ticket, telecom offer/bill reference code (`Fawry Pay`), medical lab notice, university notice, scheduled delivery notice with concrete tracking number, or an official alert pointing exclusively to an official branch/verified short hotline/in-app screen?
   - Or does it pressure the recipient to **act immediately**: send money back, tap an external suspicious link, call an unverified mobile number, enter/share OTP/PIN/CVV, claim a prize/grant, or **"update details / verify identity / pay a fine / avoid urgent tonight disconnection from an unverified sender"** without pointing to an official branch/app/tracking ID? Even **linkless** vague demands to update personal data or reactivate a suspended service represent high `action_pressure` and `credential_request` (`70–95`).
2. **Urgency & Emotional Manipulation**:
   - Threats of account freeze/deletion within hours, legal action, or urgent sympathy ("ابني في المستشفى رجعلي الفلوس") or greed ("مبروك كسبت ٥٠ ألف جنيه").

## Internal Consistency Dimensions
1. **Arithmetic & Fee Plausibility**:
   - Do stated transfer amount, fee, and new balance align logically? Are fees wildly unrealistic or missing expected wallet context?
2. **Provider Style & Technical Plausibility**:
   - Does the phrasing match official Egyptian financial communication, or are there suspicious script mixes, broken formatting, fake reference codes (e.g., `123456`), or a mismatch between the claimed institution and the URL/callback phone number?
   - Note: Franco-Arabic (`Arabizi`) or casual Egyptian dialect from a service claiming to be a major bank/InstaPay is a strong inconsistency signal (though normal from a personal contact).

Return concise JSON with `intent_assessment` and `consistency_assessment` in simple Egyptian Arabic.
