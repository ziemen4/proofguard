type Incident is Data:
  Incident{id: PGBytes, details: PGBytes}

def describe(incident: Incident) -> PGBytes:
  match incident:
    case Incident{id, details}:
      header = pg_append(pg_text("Incident "), id)
      body = pg_append(pg_text(" reported "), details)
      pg_append(header, body)

def build(+inputs: PGInputs) -> PGIO:
  PGWrite{PGZero{}, pg_input(PGZero{}, inputs), PGWrite{PGNext{PGZero{}}, describe(Incident{pg_input(PGZero{}, inputs), pg_input(PGNext{PGZero{}}, inputs)}), PGDone{}}}

def main(inputs):
  build(inputs)
