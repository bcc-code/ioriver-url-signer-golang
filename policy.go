package urlsigner

type Policy struct {
	Resources string
	Condition Condition
}

type Condition struct {
	EndTime     int64
	StartTime   *int64
	IPAddresses *string
}

type KeyInfo struct {
	CloudFrontKeyID string
	FastlyKeyID     string
	AkamaiKeyID     string
}
