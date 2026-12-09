<script setup lang="ts">
import Stripe from 'stripe';
const stripe = new Stripe('k');
const pi = await stripe.paymentIntents.retrieve('x');
console.log(pi.charges);
</script>
