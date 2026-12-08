// Native strict assertions with a public, structured failure record.
// Callers pass only public observations, never signer objects or filesystem paths.
import native from "node:assert/strict";

function report(error, operator, actual, expected) {
  const match=error.stack?.match(/ordinary-(?:esdt|canonical|observation|balance)\.mjs:\d+:\d+/);
  console.log(JSON.stringify({kind:"ordinary-assertion-failure",
    check:match?.[0] ?? "ordinary assertion", operator, actual, expected},
    (_, v)=>v===undefined?{unavailable:true}:typeof v==="bigint"?v.toString():v));
  throw error;
}
function assert(condition, message, actual, expected) {
  try { native(condition,message); } catch (error) { report(error,"predicate",actual,expected); }
}
for (const method of ["equal","notEqual","deepEqual"]) {
  assert[method]=(actual,expected,message)=>{
    try { native[method](actual,expected,message); } catch (error) { report(error,method,actual,expected); }
  };
}
export default assert;
