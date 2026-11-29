package bulwark.authz

# The embedded baseline allow (spec 006 AC-7): every approved tool may run,
# unless an operator deny or ask rule says otherwise.
allow contains "baseline-approved-tool" if input.tool.pin_status == "approved"
