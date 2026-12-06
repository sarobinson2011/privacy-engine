"""Independent literal-field-class fixture; ordinary token/OBLIGATION IDs unchanged."""
from .construct import dataset,gamma_model,delta_model

def literal(name='GAMMA'):
    model,pairs=(gamma_model if name=='GAMMA' else delta_model)()
    previous=model['surfaces'][0]['node_id'];new='SECURITY:ALGORITHM.$record'
    model['surfaces'][0]['node_id']=new
    for token in model['tokens']:
        if token['surface']==previous:token['surface']=new
    for relation in model['relations']:
        for field in ('from_node','to_node'):
            if relation[field]==previous:relation[field]=new
    return dataset(name,model_override=(model,pairs),profile_serial=511 if name=='GAMMA' else 512)
