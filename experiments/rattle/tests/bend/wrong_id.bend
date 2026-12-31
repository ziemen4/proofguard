def build(+inputs: PGInputs) -> PGIO:
  PGWrite{PGZero{}, pg_text("Filed"), PGWrite{PGNext{PGZero{}}, pg_input(PGNext{PGZero{}}, inputs), PGDone{}}}

def main(inputs):
  build(inputs)
