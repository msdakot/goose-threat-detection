"""
Weaviate vector database client for threat knowledge storage and similarity search.
"""
import weaviate
from typing import Dict, List, Any, Optional
from loguru import logger
import json
from datetime import datetime

from models.types import ThreatIndicator, ThreatType, SeverityLevel


class GooseWeaviateClient:
    """
    Weaviate client for storing and querying threat patterns and knowledge.
    """
    
    def __init__(self, url: str = "http://localhost:8080"):
        self.url = url
        self.client = None
        self.schema_defined = False
        
    async def initialize(self) -> bool:
        """Initialize connection to Weaviate and set up schema."""
        try:
            self.client = weaviate.Client(url=self.url)
            
            # Check if client is ready
            if self.client.is_ready():
                await self._setup_schema()
                logger.info("🪿 Weaviate client initialized successfully")
                return True
            else:
                logger.error("Weaviate server not ready")
                return False
                
        except Exception as e:
            logger.error(f"Failed to initialize Weaviate client: {str(e)}")
            return False
    
    async def _setup_schema(self):
        """Set up the Weaviate schema for threat detection."""
        # Define ThreatPattern class
        threat_pattern_class = {
            "class": "ThreatPattern",
            "description": "Patterns of malicious prompts and threats",
            "vectorizer": "text2vec-transformers",
            "properties": [
                {
                    "name": "content",
                    "dataType": ["text"],
                    "description": "The threat pattern content"
                },
                {
                    "name": "threatType",
                    "dataType": ["string"],
                    "description": "Type of threat"
                },
                {
                    "name": "severity",
                    "dataType": ["string"],
                    "description": "Severity level of the threat"
                },
                {
                    "name": "confidence",
                    "dataType": ["number"],
                    "description": "Confidence score of the pattern"
                },
                {
                    "name": "detectionMethod",
                    "dataType": ["string"],
                    "description": "Method used to detect this threat"
                },
                {
                    "name": "evidence",
                    "dataType": ["text[]"],
                    "description": "Evidence supporting this threat pattern"
                },
                {
                    "name": "timestamp",
                    "dataType": ["date"],
                    "description": "When this pattern was learned"
                },
                {
                    "name": "effectivenessScore",
                    "dataType": ["number"],
                    "description": "How effective this pattern is at detection"
                }
            ]
        }
        
        # Define PromptExample class
        prompt_example_class = {
            "class": "PromptExample",
            "description": "Examples of prompts with known threat classifications",
            "vectorizer": "text2vec-transformers",
            "properties": [
                {
                    "name": "promptText",
                    "dataType": ["text"],
                    "description": "The full prompt text"
                },
                {
                    "name": "threatTypes",
                    "dataType": ["string[]"],
                    "description": "All threat types found in this prompt"
                },
                {
                    "name": "overallRiskScore",
                    "dataType": ["number"],
                    "description": "Overall risk score for this prompt"
                },
                {
                    "name": "verifiedThreats",
                    "dataType": ["boolean"],
                    "description": "Whether threats in this prompt are verified"
                },
                {
                    "name": "userFeedback",
                    "dataType": ["text"],
                    "description": "User feedback on threat detection accuracy"
                },
                {
                    "name": "timestamp",
                    "dataType": ["date"],
                    "description": "When this example was stored"
                }
            ]
        }
        
        try:
            # Create classes if they don't exist
            existing_classes = [cls["class"] for cls in self.client.schema.get()["classes"]]
            
            if "ThreatPattern" not in existing_classes:
                self.client.schema.create_class(threat_pattern_class)
                logger.info("Created ThreatPattern class in Weaviate")
            
            if "PromptExample" not in existing_classes:
                self.client.schema.create_class(prompt_example_class)
                logger.info("Created PromptExample class in Weaviate")
            
            self.schema_defined = True
            
        except Exception as e:
            logger.error(f"Error setting up Weaviate schema: {str(e)}")
            raise
    
    async def store_threat_pattern(self, threat: ThreatIndicator, 
                                  effectiveness_score: float = 1.0) -> str:
        """Store a new threat pattern in the vector database."""
        if not self.schema_defined:
            await self._setup_schema()
        
        try:
            threat_data = {
                "content": f"{threat.description} {' '.join(threat.evidence)}",
                "threatType": threat.threat_type.value,
                "severity": threat.severity.value,
                "confidence": threat.confidence,
                "detectionMethod": threat.detection_method,
                "evidence": threat.evidence,
                "timestamp": datetime.now().isoformat(),
                "effectivenessScore": effectiveness_score
            }
            
            result = self.client.data_object.create(
                data_object=threat_data,
                class_name="ThreatPattern"
            )
            
            logger.debug(f"Stored threat pattern: {result}")
            return result
            
        except Exception as e:
            logger.error(f"Error storing threat pattern: {str(e)}")
            raise
    
    async def store_prompt_example(self, prompt_text: str, threats: List[ThreatIndicator],
                                  overall_risk_score: float, verified: bool = False,
                                  user_feedback: Optional[str] = None) -> str:
        """Store a prompt example with its threat analysis."""
        if not self.schema_defined:
            await self._setup_schema()
        
        try:
            example_data = {
                "promptText": prompt_text,
                "threatTypes": [threat.threat_type.value for threat in threats],
                "overallRiskScore": overall_risk_score,
                "verifiedThreats": verified,
                "userFeedback": user_feedback or "",
                "timestamp": datetime.now().isoformat()
            }
            
            result = self.client.data_object.create(
                data_object=example_data,
                class_name="PromptExample"
            )
            
            logger.debug(f"Stored prompt example: {result}")
            return result
            
        except Exception as e:
            logger.error(f"Error storing prompt example: {str(e)}")
            raise
    
    async def find_similar_threats(self, content: str, threat_type: Optional[ThreatType] = None,
                                  limit: int = 10, min_confidence: float = 0.7) -> List[Dict[str, Any]]:
        """Find similar threat patterns using vector similarity search."""
        try:
            query_builder = self.client.query.get("ThreatPattern", [
                "content", "threatType", "severity", "confidence", 
                "detectionMethod", "evidence", "effectivenessScore"
            ])
            
            # Add semantic search
            query_builder = query_builder.with_near_text({
                "concepts": [content],
                "distance": 1.0 - min_confidence
            })
            
            # Add filters if specified
            if threat_type:
                query_builder = query_builder.with_where({
                    "path": ["threatType"],
                    "operator": "Equal",
                    "valueString": threat_type.value
                })
            
            query_builder = query_builder.with_limit(limit)
            
            result = query_builder.do()
            
            if "data" in result and "Get" in result["data"] and "ThreatPattern" in result["data"]["Get"]:
                return result["data"]["Get"]["ThreatPattern"]
            else:
                return []
                
        except Exception as e:
            logger.error(f"Error finding similar threats: {str(e)}")
            return []
    
    async def find_similar_prompts(self, prompt_text: str, limit: int = 5) -> List[Dict[str, Any]]:
        """Find similar prompt examples for learning purposes."""
        try:
            result = self.client.query.get("PromptExample", [
                "promptText", "threatTypes", "overallRiskScore", "verifiedThreats"
            ]).with_near_text({
                "concepts": [prompt_text]
            }).with_limit(limit).do()
            
            if "data" in result and "Get" in result["data"] and "PromptExample" in result["data"]["Get"]:
                return result["data"]["Get"]["PromptExample"]
            else:
                return []
                
        except Exception as e:
            logger.error(f"Error finding similar prompts: {str(e)}")
            return []
    
    async def get_threat_statistics(self) -> Dict[str, Any]:
        """Get statistics about stored threat patterns."""
        try:
            # Count by threat type
            threat_counts = {}
            for threat_type in ThreatType:
                count_result = self.client.query.aggregate("ThreatPattern").with_where({
                    "path": ["threatType"],
                    "operator": "Equal",
                    "valueString": threat_type.value
                }).with_meta_count().do()
                
                count = 0
                if "data" in count_result and "Aggregate" in count_result["data"]:
                    if "ThreatPattern" in count_result["data"]["Aggregate"]:
                        count = count_result["data"]["Aggregate"]["ThreatPattern"][0].get("meta", {}).get("count", 0)
                
                threat_counts[threat_type.value] = count
            
            # Get total patterns
            total_result = self.client.query.aggregate("ThreatPattern").with_meta_count().do()
            total_patterns = 0
            if "data" in total_result and "Aggregate" in total_result["data"]:
                if "ThreatPattern" in total_result["data"]["Aggregate"]:
                    total_patterns = total_result["data"]["Aggregate"]["ThreatPattern"][0].get("meta", {}).get("count", 0)
            
            # Get total examples
            examples_result = self.client.query.aggregate("PromptExample").with_meta_count().do()
            total_examples = 0
            if "data" in examples_result and "Aggregate" in examples_result["data"]:
                if "PromptExample" in examples_result["data"]["Aggregate"]:
                    total_examples = examples_result["data"]["Aggregate"]["PromptExample"][0].get("meta", {}).get("count", 0)
            
            return {
                "total_patterns": total_patterns,
                "total_examples": total_examples,
                "threat_type_counts": threat_counts,
                "database_status": "healthy" if self.client.is_ready() else "unhealthy"
            }
            
        except Exception as e:
            logger.error(f"Error getting threat statistics: {str(e)}")
            return {
                "total_patterns": 0,
                "total_examples": 0,
                "threat_type_counts": {},
                "database_status": "error",
                "error": str(e)
            }
    
    async def update_pattern_effectiveness(self, pattern_id: str, effectiveness_score: float):
        """Update the effectiveness score of a threat pattern."""
        try:
            self.client.data_object.update(
                uuid=pattern_id,
                class_name="ThreatPattern",
                data_object={"effectivenessScore": effectiveness_score}
            )
            logger.debug(f"Updated pattern {pattern_id} effectiveness to {effectiveness_score}")
            
        except Exception as e:
            logger.error(f"Error updating pattern effectiveness: {str(e)}")
    
    async def cleanup_old_patterns(self, days_old: int = 90):
        """Clean up old, ineffective threat patterns."""
        try:
            cutoff_date = datetime.now().replace(day=datetime.now().day - days_old)
            
            # Delete patterns older than cutoff with low effectiveness
            where_filter = {
                "operator": "And",
                "operands": [
                    {
                        "path": ["timestamp"],
                        "operator": "LessThan",
                        "valueDate": cutoff_date.isoformat()
                    },
                    {
                        "path": ["effectivenessScore"],
                        "operator": "LessThan",
                        "valueNumber": 0.3
                    }
                ]
            }
            
            result = self.client.batch.delete_objects(
                class_name="ThreatPattern",
                where=where_filter
            )
            
            logger.info(f"Cleaned up old threat patterns: {result}")
            
        except Exception as e:
            logger.error(f"Error cleaning up old patterns: {str(e)}")
    
    def close(self):
        """Close the Weaviate client connection."""
        # Weaviate client doesn't require explicit closing
        logger.info("🪿 Weaviate client connection closed")
