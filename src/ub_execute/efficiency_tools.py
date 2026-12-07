"""New tool descriptors. Existing descriptors remain unchanged."""
DESCRIPTIONS = {
    'workflow_v2_context_prepare':'Prepare source-linked role context locally. Preserve the original journal, owner, and all validation gates. Read required artifact pages before assignment.',
    'workflow_v2_bounded_call':'Run one supported read operation with a bounded response. Preserve the complete result in a private SHA-256 artifact.',
    'workflow_v2_artifact_read':'Read a bounded UTF-8 page of a verified private result artifact. Continue until every required page is read.',
    'workflow_v2_usage_record':'Record one idempotent usage delta with explicit provenance. Unknown tokens and subscription credits remain unknown.',
    'workflow_v2_usage_report':'Report measured local work and separately labelled hosted usage. Return bounded pages without inferring subscription billing.',
}
STATE = {'state_dir':{'type':'string'}}
BUDGET = {'max_bytes':{'type':'integer','minimum':2048,'maximum':65536}}
SCHEMAS = {
    'workflow_v2_context_prepare':{**STATE,**BUDGET,'workflow_input':{'type':'object'},'repository_root':{'type':'string'},
        'task_id':{'type':'string'},'state_path':{'type':'string'},'role':{'type':'string'},'prepare_options':{'type':['object','null']}},
    'workflow_v2_bounded_call':{**STATE,**BUDGET,'request':{'type':'object'}},
    'workflow_v2_artifact_read':{**STATE,**BUDGET,'artifact_sha256':{'type':'string'},'offset':{'type':'integer'}},
    'workflow_v2_usage_record':{**STATE,**BUDGET,'record':{'type':'object'}},
    'workflow_v2_usage_report':{**STATE,**BUDGET,'after':{'type':'integer'},'limit':{'type':'integer'},
        'group_after':{'type':'integer'},'through_sequence':{'type':['integer','null']}},
}
OPTIONAL = {name:{'max_bytes'} for name in DESCRIPTIONS}
OPTIONAL['workflow_v2_context_prepare'] |= {'role','prepare_options'}
OPTIONAL['workflow_v2_artifact_read'] |= {'offset'}
OPTIONAL['workflow_v2_usage_report'] |= {'after','limit','group_after','through_sequence'}
