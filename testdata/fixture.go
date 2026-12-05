package testdata

import (
	_ "embed"
	"encoding/json"

	"github.com/mayowa-id/cloud-shield/internal/shared"
)

//go:embed assessment.json
var assessment []byte

func Assessment() (shared.AssessmentInput, error) {
	var input shared.AssessmentInput
	err := json.Unmarshal(assessment, &input)
	return input, err
}
