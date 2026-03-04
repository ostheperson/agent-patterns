package main

import (
	"context"
	"log"
	"os"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"google.golang.org/adk/agent"
	"google.golang.org/adk/agent/llmagent"
	"google.golang.org/adk/cmd/launcher"
	"google.golang.org/adk/cmd/launcher/console"
	"google.golang.org/adk/model/gemini"
	"google.golang.org/adk/session"
	"google.golang.org/adk/tool"
	"google.golang.org/adk/tool/functiontool"
	"google.golang.org/genai"
)

func main() {
	ctx := context.Background()

	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		log.Fatalf("unable to load SDK config, %v", err)
	}

	sessionService := session.InMemoryService()

	userID := "user-1"
	sessionID := "session-1"

	_, err = sessionService.Create(
		ctx,
		&session.CreateRequest{
			AppName:   "bubbletea-app",
			UserID:    userID,
			SessionID: sessionID,
		},
	)
	if err != nil {
		log.Fatalf("failed to create session: %v", err)
	}

	gModel, err := gemini.NewModel(ctx, "gemini-2.5-flash", &genai.ClientConfig{
		APIKey: os.Getenv("GOOGLE_API_KEY"),
	})
	if err != nil {
		log.Fatalf("Failed to create model: %v", err)
	}

	s3Client := s3.NewFromConfig(cfg)
	iamClient := iam.NewFromConfig(cfg)
	ec2Client := ec2.NewFromConfig(cfg)

	s3Tool, _ := functiontool.New(
		functiontool.Config{
			Name:        "AuditS3Bucket",
			Description: "Verify if an S3 bucket exists and audit its public access security configuration",
		},
		func(ctx tool.Context, args s3AuditArgs) (s3AuditResult, error) {
			return auditS3Bucket(ctx, args, s3Client)
		},
	)

	iamTool, _ := functiontool.New(
		functiontool.Config{
			Name:        "GetIAMUserStatus",
			Description: "Get IAM user status and creation date",
		},
		func(ctx tool.Context, args iamAuditArgs) (iamAuditResult, error) {
			return getIAMUserStatus(ctx, args, iamClient)
		},
	)

	ec2Tool, _ := functiontool.New(
		functiontool.Config{
			Name:        "AuditSecurityGroups",
			Description: "Audit security group rules for a VPC",
		},
		func(ctx tool.Context, args vpcAuditArgs) (vpcAuditResult, error) {
			return auditSecurityGroups(ctx, args, ec2Client)
		},
	)

	a, err := llmagent.New(llmagent.Config{
		Name:        "aws_auditor",
		Model:       gModel,
		Description: "AWS Auditor",
		Instruction: `
You are an AWS security auditor.

When users ask about AWS resources:
- Select the correct tool
- Call it with proper arguments
- Return a concise audit report
`,
		Tools: []tool.Tool{s3Tool, iamTool, ec2Tool},
	})
	if err != nil {
		log.Fatal(err)
	}

	config := &launcher.Config{
		AgentLoader: agent.NewSingleLoader(a),
	}

	l := console.NewLauncher()
	if err := l.Run(ctx, config); err != nil {
		log.Fatal(err)
	}
}
